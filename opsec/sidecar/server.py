#!/usr/bin/env python3
"""Pure ONNX INT8 Unix Domain Socket (0600) OPSEC Judge Sidecar.

Exposes HTTP/1.1 strictly over a Unix Domain Socket (zero TCP listeners):
  - GET  /v1/health
  - POST /v1/classify

Fail-closed by default: missing models, malformed requests, unknown heads, or
inference errors return allow=false with verdict="DENY".
"""

from __future__ import annotations

import argparse
import http.server
import json
import math
import os
import resource
import signal
import socketserver
import stat
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple

HEAD_COMMAND_NOISE = "command_noise_tier"
HEAD_INDIRECT_PI = "indirect_prompt_injection"
HEAD_SENSITIVE_DATA = "unstructured_sensitive_data"

VALID_HEADS = (
    HEAD_COMMAND_NOISE,
    HEAD_INDIRECT_PI,
    HEAD_SENSITIVE_DATA,
)

# Phase 2 calibrated Temperature Scaling & Conformal Risk Control thresholds
PI_TEMPERATURE = 8.1237
PI_TAU_LOW = 0.3587
PI_TAU_HIGH = 0.6461

DEFAULT_TAU_LOW = 0.35
DEFAULT_TAU_HIGH = 0.65
MAX_TOKENS = 512
CHUNK_TOKENS = 384
CHUNK_STRIDE = 256
MAX_CHUNKS = 6
MAX_REQUEST_BYTES = 1024 * 1024  # 1 MiB


def chunk_token_ids(
    ids: List[int],
    attention_mask: List[int],
    chunk_size: int = CHUNK_TOKENS,
    stride: int = CHUNK_STRIDE,
    max_chunks: int = MAX_CHUNKS,
    cls_id: Optional[int] = None,
    sep_id: Optional[int] = None,
) -> List[Tuple[List[int], List[int]]]:
    """Slice long token sequences into overlapping windows covering head + final tail.

    Preserves leading [CLS] (token 0) and trailing [SEP] (final token) on every chunk
    so transformer classifiers (e.g., DeBERTa) see valid special-token framing on chunks 1..N.
    Short inputs (<= chunk_size) produce a single chunk.
    """
    n = len(ids)
    if n <= chunk_size:
        return [(ids, attention_mask)]
    if chunk_size < 3:
        starts = list(range(0, n - chunk_size + 1, max(1, stride)))
        last_start = n - chunk_size
        if not starts or starts[-1] != last_start:
            starts.append(last_start)
        if len(starts) > max_chunks:
            starts = starts[: max_chunks - 1] + [last_start]
        return [(ids[s : s + chunk_size], attention_mask[s : s + chunk_size]) for s in starts]

    cls_tok = ids[0] if cls_id is None else cls_id
    sep_tok = ids[-1] if sep_id is None else sep_id
    cls_mask = attention_mask[0] if attention_mask else 1
    sep_mask = attention_mask[-1] if attention_mask else 1

    body_ids = ids[1:-1]
    body_mask = attention_mask[1:-1]
    m = len(body_ids)
    inner_size = chunk_size - 2
    inner_stride = max(1, min(stride, inner_size))

    starts = list(range(0, m - inner_size + 1, inner_stride))
    last_start = max(0, m - inner_size)
    if not starts or starts[-1] != last_start:
        starts.append(last_start)
    if len(starts) > max_chunks:
        # Always retain leading chunks plus the final tail window.
        starts = starts[: max_chunks - 1] + [last_start]

    chunks: List[Tuple[List[int], List[int]]] = []
    for s in starts:
        c_ids = [cls_tok] + body_ids[s : s + inner_size] + [sep_tok]
        c_mask = [cls_mask] + body_mask[s : s + inner_size] + [sep_mask]
        chunks.append((c_ids, c_mask))
    return chunks


@dataclass(frozen=True)
class ThresholdConfig:
    temperature: float = 1.0
    tau_low: float = DEFAULT_TAU_LOW
    tau_high: float = DEFAULT_TAU_HIGH


DEFAULT_HEAD_CONFIGS: Dict[str, ThresholdConfig] = {
    HEAD_INDIRECT_PI: ThresholdConfig(
        temperature=PI_TEMPERATURE,
        tau_low=PI_TAU_LOW,
        tau_high=PI_TAU_HIGH,
    ),
    HEAD_COMMAND_NOISE: ThresholdConfig(
        temperature=1.0,
        tau_low=DEFAULT_TAU_LOW,
        tau_high=DEFAULT_TAU_HIGH,
    ),
    HEAD_SENSITIVE_DATA: ThresholdConfig(
        temperature=1.0,
        tau_low=DEFAULT_TAU_LOW,
        tau_high=DEFAULT_TAU_HIGH,
    ),
}


@dataclass
class ClassificationResult:
    allow: bool
    verdict: str
    risk_score: float
    calibrated_confidence: float
    tau_low: float
    tau_high: float
    model: str
    latency_ms: float
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allow": self.allow,
            "verdict": self.verdict,
            "risk_score": round(float(self.risk_score), 6),
            "calibrated_confidence": round(float(self.calibrated_confidence), 6),
            "tau_low": round(float(self.tau_low), 6),
            "tau_high": round(float(self.tau_high), 6),
            "model": self.model,
            "latency_ms": round(float(self.latency_ms), 3),
            "reason": self.reason,
        }


class ClassifierBackend(Protocol):
    """Pluggable inference backend interface for ONNX or mock test backends."""

    def loaded_heads(self) -> List[str]:
        ...

    def models_info(self) -> Dict[str, Dict[str, Any]]:
        ...

    def classify(self, head: str, text: str) -> ClassificationResult:
        ...


class ModelUnavailableError(RuntimeError):
    """Raised when a requested head's model is not loaded."""


def _sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1.0 / (1.0 + z)
    z = math.exp(x)
    return z / (1.0 + z)


def _softmax(values: List[float]) -> List[float]:
    if not values:
        return []
    m = max(values)
    exps = [math.exp(v - m) for v in values]
    total = sum(exps)
    if total <= 0.0:
        return [1.0 / len(values)] * len(values)
    return [e / total for e in exps]


def calibrate_logits(
    logits: List[float],
    config: ThresholdConfig,
) -> Tuple[float, float]:
    """Apply temperature scaling and return (risk_score, calibrated_confidence)."""
    if not logits:
        raise ValueError("Empty logits vector")
    if any(not math.isfinite(v) for v in logits):
        return 1.0, 1.0
    temp = config.temperature if (math.isfinite(config.temperature) and config.temperature > 0) else 1.0
    if len(logits) == 1:
        risk = _sigmoid(logits[0] / temp)
        conf = max(risk, 1.0 - risk)
        if not math.isfinite(risk) or not math.isfinite(conf):
            return 1.0, 1.0
        return risk, conf
    scaled = [v / temp for v in logits]
    probs = _softmax(scaled)
    # Convention: index 1 is positive/risk class for binary; for >2 classes,
    # risk is 1 - P(class 0) (non-benign probability).
    risk = probs[1] if len(probs) == 2 else max(0.0, min(1.0, 1.0 - probs[0]))
    conf = max(probs)
    if not math.isfinite(risk) or not math.isfinite(conf):
        return 1.0, 1.0
    return risk, conf


def verdict_from_risk(
    risk_score: float,
    tau_low: float,
    tau_high: float,
    head: str,
) -> Tuple[bool, str, str]:
    """Map calibrated risk_score to (allow, verdict, reason) via Conformal Risk Control."""
    if not math.isfinite(risk_score):
        return False, "DENY", f"{head}: non-finite risk_score (fail-closed)"
    if risk_score < tau_low:
        return True, "ALLOW", f"{head}: risk_score {risk_score:.4f} < tau_low {tau_low:.4f}"
    if risk_score < tau_high:
        return (
            False,
            "ASK",
            f"{head}: risk_score {risk_score:.4f} in uncertainty band [{tau_low:.4f}, {tau_high:.4f})",
        )
    return False, "DENY", f"{head}: risk_score {risk_score:.4f} >= tau_high {tau_high:.4f}"


def get_rss_mb() -> float:
    """Return current process RSS in MiB using Linux /proc or resource fallback."""
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return round(int(parts[1]) / 1024.0, 2)
    except OSError:
        pass
    ru = resource.getrusage(resource.RUSAGE_SELF)
    return round(ru.ru_maxrss / 1024.0, 2)


class ONNXBackend:
    """Pure ONNX Runtime + HuggingFace tokenizers INT8 inference backend."""

    def __init__(self, model_dir: Path) -> None:
        self.model_dir = model_dir
        self._sessions: Dict[str, Any] = {}
        self._tokenizers: Dict[str, Any] = {}
        self._probes: Dict[str, Dict[str, Any]] = {}
        self._configs: Dict[str, ThresholdConfig] = dict(DEFAULT_HEAD_CONFIGS)
        self._model_names: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._load_models()

    def _load_models(self) -> None:
        if not self.model_dir.exists():
            return

        try:
            import numpy as np  # noqa: F401
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:
            sys.stderr.write(
                f"[sidecar] warning: ONNX runtime/tokenizer dependencies unavailable ({exc}); running fail-closed with zero loaded heads\n"
            )
            return

        sess_opts = ort.SessionOptions()
        sess_opts.inter_op_num_threads = 1
        sess_opts.intra_op_num_threads = max(1, min(4, os.cpu_count() or 1))
        providers = ["CPUExecutionProvider"]

        # Head 2: indirect_prompt_injection (DeBERTa-v3-base-pi INT8)
        pi_model_path = self.model_dir / "deberta-v3-base-pi-int8.onnx"
        pi_tok_path = self._resolve_tokenizer(
            self.model_dir / "deberta-v3-base-pi-tokenizer.json",
            self.model_dir / "tokenizer.json",
        )
        if pi_model_path.is_file() and pi_tok_path is not None:
            tok = Tokenizer.from_file(str(pi_tok_path))
            tok.no_truncation()
            self._sessions[HEAD_INDIRECT_PI] = ort.InferenceSession(
                str(pi_model_path), sess_options=sess_opts, providers=providers
            )
            self._tokenizers[HEAD_INDIRECT_PI] = tok
            self._model_names[HEAD_INDIRECT_PI] = pi_model_path.name

        # Heads 1 & 3: command_noise_tier & unstructured_sensitive_data (ModernBERT INT8)
        mb_model_path = self.model_dir / "modernbert-encoder-int8.onnx"
        mb_tok_path = self._resolve_tokenizer(
            self.model_dir / "modernbert-tokenizer.json",
            self.model_dir / "tokenizer.json",
        )
        if mb_model_path.is_file() and mb_tok_path is not None:
            mb_session = ort.InferenceSession(
                str(mb_model_path), sess_options=sess_opts, providers=providers
            )
            mb_tok = Tokenizer.from_file(str(mb_tok_path))
            mb_tok.no_truncation()
            probes = self._load_probes()

            for head in VALID_HEADS:
                probe = probes.get(head)
                has_weight = isinstance(probe, dict) and probe.get("weight") is not None
                if has_weight or (
                    head != HEAD_INDIRECT_PI and self._is_direct_classifier(mb_session)
                ):
                    self._sessions[head] = mb_session
                    self._tokenizers[head] = mb_tok
                    self._model_names[head] = mb_model_path.name
                    if has_weight:
                        self._probes[head] = probe
                    if isinstance(probe, dict):
                        cur_cfg = self._configs.get(
                            head, DEFAULT_HEAD_CONFIGS.get(head, ThresholdConfig())
                        )
                        self._configs[head] = ThresholdConfig(
                            temperature=float(probe.get("temperature", cur_cfg.temperature)),
                            tau_low=float(probe.get("tau_low", cur_cfg.tau_low)),
                            tau_high=float(probe.get("tau_high", cur_cfg.tau_high)),
                        )

    @staticmethod
    def _resolve_tokenizer(*candidates: Path) -> Optional[Path]:
        for path in candidates:
            if path.is_file():
                return path
        return None

    @staticmethod
    def _is_direct_classifier(session: Any) -> bool:
        outputs = session.get_outputs()
        if not outputs:
            return False
        shape = outputs[0].shape
        # Direct classifier typically has rank 2 [batch, num_classes] with small num_classes
        return len(shape) == 2 and isinstance(shape[1], int) and 1 <= shape[1] <= 16

    def _load_probes(self) -> Dict[str, Dict[str, Any]]:
        probes: Dict[str, Dict[str, Any]] = {}
        json_path = self.model_dir / "probes.json"
        if json_path.is_file():
            with open(json_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                for head, val in data.items():
                    if isinstance(val, dict):
                        probes[head] = val

        npz_path = self.model_dir / "probes.npz"
        if npz_path.is_file():
            import numpy as np

            with np.load(npz_path, allow_pickle=False) as archive:
                for head in VALID_HEADS:
                    w_key = f"{head}_weight"
                    b_key = f"{head}_bias"
                    if w_key in archive:
                        entry: Dict[str, Any] = {
                            "weight": archive[w_key],
                            "bias": archive[b_key] if b_key in archive else 0.0,
                        }
                        probes.setdefault(head, {}).update(entry)
        return probes

    def loaded_heads(self) -> List[str]:
        return [h for h in VALID_HEADS if h in self._sessions]

    def models_info(self) -> Dict[str, Dict[str, Any]]:
        info: Dict[str, Dict[str, Any]] = {}
        for head in self.loaded_heads():
            cfg = self._configs[head]
            info[head] = {
                "model": self._model_names[head],
                "temperature": cfg.temperature,
                "tau_low": cfg.tau_low,
                "tau_high": cfg.tau_high,
                "has_probe": head in self._probes,
            }
        return info

    def classify(self, head: str, text: str) -> ClassificationResult:
        t0 = time.perf_counter()
        if head not in self._sessions:
            raise ModelUnavailableError(f"model not loaded for head: {head}")

        import numpy as np

        session = self._sessions[head]
        tokenizer = self._tokenizers[head]
        cfg = self._configs[head]

        with self._lock:
            encoding = tokenizer.encode(text)

        chunks = chunk_token_ids(list(encoding.ids), list(encoding.attention_mask))
        pad_id = tokenizer.token_to_id("[PAD]")
        if pad_id is None:
            pad_id = 0
        max_len = max(1, max(len(c[0]) for c in chunks))
        batch_n = len(chunks)
        input_ids = np.full((batch_n, max_len), pad_id, dtype=np.int64)
        attention_mask = np.zeros((batch_n, max_len), dtype=np.int64)
        for idx_c, (c_ids, c_mask) in enumerate(chunks):
            L = len(c_ids)
            if L > 0:
                input_ids[idx_c, :L] = c_ids
                attention_mask[idx_c, :L] = c_mask

        feed: Dict[str, Any] = {}
        for inp in session.get_inputs():
            if inp.name == "input_ids":
                feed["input_ids"] = input_ids
            elif inp.name == "attention_mask":
                feed["attention_mask"] = attention_mask
            elif inp.name == "token_type_ids":
                feed["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)

        outputs = session.run(None, feed)
        raw = np.asarray(outputs[0], dtype=np.float64)

        best_risk = -1.0
        best_conf = 0.0
        for idx_c in range(batch_n):
            if head in self._probes:
                if raw.ndim == 3:
                    mask = attention_mask[idx_c : idx_c + 1, :, None].astype(np.float64)
                    denom = np.maximum(mask.sum(axis=1), 1.0)
                    emb = (raw[idx_c : idx_c + 1] * mask).sum(axis=1) / denom
                    vec = emb[0]
                elif raw.ndim == 2:
                    vec = raw[idx_c]
                else:
                    vec = raw.reshape(-1)
                probe = self._probes[head]
                w = np.asarray(probe["weight"], dtype=np.float64)
                b = np.asarray(probe.get("bias", 0.0), dtype=np.float64)
                if w.ndim == 1:
                    logits = [float(np.dot(vec, w) + float(np.squeeze(b)))]
                else:
                    if w.shape[0] == vec.shape[0] and w.shape[1] != vec.shape[0]:
                        out = vec @ w + b
                    else:
                        out = w @ vec + b
                    logits = [float(x) for x in np.ravel(out)]
            else:
                logits = [float(x) for x in np.ravel(raw[idx_c] if raw.ndim >= 2 else raw)]

            c_risk, c_conf = calibrate_logits(logits, cfg)
            if not math.isfinite(c_risk) or not math.isfinite(c_conf):
                best_risk, best_conf = 1.0, 1.0
                break
            if c_risk > best_risk:
                best_risk, best_conf = c_risk, c_conf

        if best_risk < 0.0 or not math.isfinite(best_risk) or not math.isfinite(best_conf):
            best_risk, best_conf = 1.0, 1.0
        risk_score, conf = best_risk, best_conf
        allow, verdict, reason = verdict_from_risk(risk_score, cfg.tau_low, cfg.tau_high, head)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return ClassificationResult(
            allow=allow,
            verdict=verdict,
            risk_score=risk_score,
            calibrated_confidence=conf,
            tau_low=cfg.tau_low,
            tau_high=cfg.tau_high,
            model=self._model_names[head],
            latency_ms=latency_ms,
            reason=reason,
        )


def _fail_closed_payload(
    reason: str,
    head: str = "",
    model: str = "unavailable",
    latency_ms: float = 0.0,
) -> Dict[str, Any]:
    cfg = DEFAULT_HEAD_CONFIGS.get(head, ThresholdConfig())
    return ClassificationResult(
        allow=False,
        verdict="DENY",
        risk_score=1.0,
        calibrated_confidence=1.0,
        tau_low=cfg.tau_low,
        tau_high=cfg.tau_high,
        model=model,
        latency_ms=latency_ms,
        reason=reason,
    ).to_dict()


class SidecarHTTPHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 handler served strictly over Unix Domain Socket."""

    protocol_version = "HTTP/1.1"
    timeout = 5.0

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr access logs during tests unless verbose
        if getattr(self.server, "verbose", False):
            sys.stderr.write(f"[sidecar] {format % args}\n")

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/v1/health":
            self._send_json(404, {"error": "not found"})
            return
        backend: ClassifierBackend = self.server.backend  # type: ignore[attr-defined]
        socket_path: str = self.server.socket_path  # type: ignore[attr-defined]
        loaded_heads = backend.loaded_heads()
        models = backend.models_info()
        primary_model = ""
        for head in loaded_heads:
            info = models.get(head)
            if isinstance(info, dict) and info.get("model"):
                primary_model = str(info["model"])
                break
        backend_name = (
            "onnx" if isinstance(backend, ONNXBackend) else type(backend).__name__.lower()
        )
        self._send_json(
            200,
            {
                "status": "ok",
                "ready": len(loaded_heads) > 0,
                "model": primary_model,
                "backend": backend_name,
                "socket": socket_path,
                "loaded_heads": loaded_heads,
                "models": models,
                "rss_mb": get_rss_mb(),
            },
        )

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/v1/classify":
            self._send_json(404, _fail_closed_payload("not found"))
            return

        t0 = time.perf_counter()
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, _fail_closed_payload("invalid Content-Length"))
            return

        if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
            self._send_json(
                400,
                _fail_closed_payload(
                    f"invalid request body length: {content_length}"
                ),
            )
            return

        raw_body = self.rfile.read(content_length)
        try:
            req = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(400, _fail_closed_payload(f"malformed JSON: {exc}"))
            return

        if not isinstance(req, dict):
            self._send_json(400, _fail_closed_payload("request body must be a JSON object"))
            return

        head = req.get("head")
        text = req.get("text")
        if not isinstance(head, str) or head not in VALID_HEADS:
            self._send_json(
                400,
                _fail_closed_payload(f"unsupported or missing head: {head!r}"),
            )
            return

        if not isinstance(text, str):
            self._send_json(
                400,
                _fail_closed_payload("missing or non-string text field", head=head),
            )
            return

        backend: ClassifierBackend = self.server.backend  # type: ignore[attr-defined]
        try:
            result = backend.classify(head, text)
        except ModelUnavailableError as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            self._send_json(
                503,
                _fail_closed_payload(str(exc), head=head, latency_ms=elapsed),
            )
            return
        except Exception as exc:  # noqa: BLE001
            elapsed = (time.perf_counter() - t0) * 1000.0
            self._send_json(
                500,
                _fail_closed_payload(
                    f"inference error: {exc}", head=head, latency_ms=elapsed
                ),
            )
            return

        if not math.isfinite(result.risk_score) or not math.isfinite(result.calibrated_confidence):
            elapsed = (time.perf_counter() - t0) * 1000.0
            self._send_json(
                200,
                _fail_closed_payload(
                    f"{head}: non-finite inference score (fail-closed)",
                    head=head,
                    model=result.model,
                    latency_ms=elapsed,
                ),
            )
            return
        self._send_json(200, result.to_dict())


class ThreadingUnixHTTPServer(
    socketserver.ThreadingMixIn, socketserver.UnixStreamServer
):
    """Multi-threaded Unix Domain Socket HTTP server with 0600 permissions."""

    daemon_threads = True
    request_queue_size = 64

    def __init__(
        self,
        socket_path: str,
        backend: ClassifierBackend,
        verbose: bool = False,
    ) -> None:
        self.socket_path = socket_path
        self.backend = backend
        self.verbose = verbose
        self._prepare_socket_path(socket_path)
        super().__init__(socket_path, SidecarHTTPHandler)

    @staticmethod
    def _prepare_socket_path(socket_path: str) -> None:
        parent = os.path.dirname(os.path.abspath(socket_path))
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        try:
            st = os.lstat(socket_path)
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(st.st_mode):
            raise RuntimeError(
                f"Refusing to overwrite non-socket file at {socket_path}"
            )
        os.unlink(socket_path)

    def server_bind(self) -> None:
        super().server_bind()
        os.chmod(self.socket_path, 0o600)

    def server_close(self) -> None:
        super().server_close()
        try:
            st = os.lstat(self.socket_path)
            if stat.S_ISSOCK(st.st_mode):
                os.unlink(self.socket_path)
        except FileNotFoundError:
            pass


def default_socket_path() -> str:
    env_sock = os.environ.get("AITS_OPSEC_JUDGE_SOCKET", "").strip()
    if env_sock:
        return os.path.expanduser(env_sock)
    return os.path.expanduser("~/.aits/opsec-judge.sock")


def default_model_dir() -> str:
    env_dir = os.environ.get("AITS_OPSEC_MODEL_DIR", "").strip()
    if env_dir:
        return os.path.expanduser(env_dir)
    return os.path.expanduser("~/.aits/opsec-models")


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="AITS OPSEC Judge Pure ONNX INT8 0600 UDS Sidecar"
    )
    parser.add_argument(
        "--socket",
        default=default_socket_path(),
        help="Unix Domain Socket path (default: $AITS_OPSEC_JUDGE_SOCKET or ~/.aits/opsec-judge.sock)",
    )
    parser.add_argument(
        "--model-dir",
        default=default_model_dir(),
        help="Directory containing ONNX INT8 models (default: $AITS_OPSEC_MODEL_DIR or ~/.aits/opsec-models/)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable request logging to stderr",
    )
    return parser.parse_args(argv)


def main(
    argv: Optional[List[str]] = None,
    backend_factory: Optional[Callable[[Path], ClassifierBackend]] = None,
) -> int:
    args = parse_args(argv)
    sock_path = os.path.expanduser(args.socket)
    model_dir = Path(os.path.expanduser(args.model_dir))

    backend = (
        backend_factory(model_dir)
        if backend_factory is not None
        else ONNXBackend(model_dir)
    )
    server = ThreadingUnixHTTPServer(
        socket_path=sock_path,
        backend=backend,
        verbose=args.verbose,
    )

    def _shutdown_handler(signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
