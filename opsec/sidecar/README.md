# AITS OPSEC Judge Sidecar

Pure ONNX INT8 Unix Domain Socket (`0600`) inference sidecar for AITS OPSEC Tier-2 classification.
**Zero TCP listeners** — communicates exclusively over a local Unix Domain Socket.

## Model Directory (`~/.aits/opsec-models/`)

Place exported ONNX INT8 weights and tokenizers outside the repository in `$AITS_OPSEC_MODEL_DIR` (default `~/.aits/opsec-models/`):

- **Head 2 (`indirect_prompt_injection`)**:
  - `deberta-v3-base-pi-int8.onnx`
  - `tokenizer.json` (or `deberta-v3-base-pi-tokenizer.json`)
  - Calibrated Temperature Scaling (`T = 8.1237`) and Conformal Risk Control thresholds (`tau_low = 0.3587`, `tau_high = 0.6461`).
- **Heads 1 & 3 (`command_noise_tier`, `unstructured_sensitive_data`)**:
  - `modernbert-encoder-int8.onnx`
  - `tokenizer.json` (or `modernbert-tokenizer.json`)
  - Optional linear-probe weights: `probes.json` and/or `probes.npz`.

Missing heads fail closed (`allow: false`, HTTP `503`, `verdict: "DENY"`).

## Option 1: Local `uv` Launcher

Creates an isolated venv in `~/.aits/oracle-sidecar/.venv` (outside the git repo) and binds `~/.aits/opsec-judge.sock` with mode `0600`:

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
- `POST /v1/classify` -> request `{"head":"indirect_prompt_injection|command_noise_tier|unstructured_sensitive_data","text":"..."}` (truncated to `<= 512` tokens)

## Tests

```bash
python3 -m unittest opsec/sidecar/test_sidecar.py
```
