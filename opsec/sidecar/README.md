# AITS OPSEC Judge Sidecar

Pure ONNX INT8 Unix Domain Socket (`0600`) inference sidecar for AITS OPSEC Tier-2 classification.
**Zero TCP listeners** — communicates exclusively over a local Unix Domain Socket.

## Model Directory (`~/.aits/opsec-models/`)

Place exported ONNX INT8 weights, probes, and tokenizers outside the repository in `$AITS_OPSEC_MODEL_DIR` (default `~/.aits/opsec-models/`):

- **Shared 3-Head Domain-Native Encoder (`ModernBERT-base` INT8, ~143 MiB):**
  - `modernbert-encoder-int8.onnx`
  - `modernbert-tokenizer.json` (or `tokenizer.json`)
  - `probes.npz` + `probes.json` containing linear-probe weights, post-quantization Temperature Scaling (`T`), and per-head Conformal Risk Control thresholds (`tau_low`, `tau_high`) for all three heads:
    - `command_noise_tier` (3-class quiet/moderate/loud)
    - `indirect_prompt_injection` (binary indirect PI)
    - `unstructured_sensitive_data` (binary PII/secret risk)
  - Uses a sliding-window head+tail max-risk chunker (`384`-token chunks, stride `256`, up to `4` chunks covering both document head and final tail) so long tool outputs cannot evade screening via 512-token tail truncation.
- **Fallback Legacy Head 2 (`deberta-v3-base-pi-int8.onnx`):** Automatically used for `indirect_prompt_injection` only if `probes.npz`/`probes.json` does not define a ModernBERT Head 2 probe.

Missing heads fail closed (`allow: false`, HTTP `503`, `verdict: "DENY"`).

## Option 1: Unified Host Stack (`make up`) or Local `uv` Launcher

`make up` automatically starts the sidecar whenever `~/.aits/opsec-models/*.onnx` and an `onnxruntime`-capable Python venv are present. To launch standalone with `uv` (creates `~/.aits/oracle-sidecar/.venv` and binds `~/.aits/opsec-judge.sock` with mode `0600`):

```bash
./opsec/sidecar/run-sidecar.sh
```

Override defaults with `--socket` / `AITS_OPSEC_JUDGE_SOCKET` and `--model-dir` / `AITS_OPSEC_MODEL_DIR`.

## Option 2: Rootless Podman (`--network=none`)

Build the image:

```bash
podman build -t aits-oracle-sidecar:latest -f opsec/sidecar/Containerfile opsec/sidecar
```

Run rootless with zero network access, read-only models, and shared `0600` UDS directory:

```bash
mkdir -p -m 700 ~/.aits
podman run --rm --name aits-oracle-sidecar \
  --network=none \
  --userns=keep-id \
  -v ~/.aits:/run/aits \
  -v ~/.aits/opsec-models:/models:ro \
  aits-oracle-sidecar:latest
```

## Endpoints (over UDS)

- `GET /v1/health` -> `{"status":"ok","socket":"...","loaded_heads":[...],"models":{...},"rss_mb":...}`
- `POST /v1/classify` -> request `{"head":"indirect_prompt_injection|command_noise_tier|unstructured_sensitive_data","text":"..."}` (head+tail sliding-window chunked up to 4×384 tokens, returning calibrated `risk_score`, `tau_low`, `tau_high`, `verdict`, and `latency_ms`)

## Tests

```bash
python3 -m unittest opsec/sidecar/test_sidecar.py
```
