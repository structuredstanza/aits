---
description: Mandatory rebuild and verification policy for AITS after every code update, commit, or merge.
---

# AITS Persistent Rebuild Rule

Whenever code, container files, shell configs, or KB rules are updated, committed, or merged in `/home/obscurity/Projects/aits`, **always rebuild all affected local artifacts before finishing** so the user's host binaries and local Podman images never drift stale:

1. **Always run Go vet, tests, and rebuild all 5 binaries:**
   ```bash
   cd /home/obscurity/Projects/aits && make vet && make test && make build
   ```
   This refreshes `bin/aits`, `bin/aits-hist`, `bin/aits-mcp`, `bin/aits-trace`, and `bin/aits-oracle`.

2. **Always rebuild local Podman images when container assets or embedded binaries change, and prune dangling layers afterward:**
   - Any change under `workstation/images/base/`, `workstation/cmd/aits-hist/`, `sentinel/`, `opsec/`, or `pkg/tui/` → run `make image-base` (rebuilds `aits/base:latest` and runs `podman image prune -f`).
   - Any change under `workstation/images/<profile>/` → rebuild `make image-<profile>` (or `make rebuild-images` if `base` changed and layered profiles are present locally).
   - Always run `make prune-images` (`podman image prune -f`) after any image rebuild to clean up replaced dangling `<none>` images/layers without touching tagged images or unrelated containers.
   - For a single full pass (vet + test + all Go binaries + `aits/base:latest` + prune): run `make rebuild-all`.

3. **Keep research and repo paths clean:**
   - Repo lives at `/home/obscurity/Projects/aits`; research corpus lives at `/home/obscurity/Projects/aits-research` (never commit corpus files, `.wrangler/`, `.venv/`, `.onnx`, or `bin/`).
   - Podman is the host container runtime (never assume Docker).
