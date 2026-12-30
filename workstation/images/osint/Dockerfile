# AITS Core — Reconnaissance & OSINT Profile (Podman / OCI Containerfile)
# Layered on stable BASE_OS_IMAGE with AITS binaries/scripts stamped last from AITS_RUNTIME_IMAGE.

ARG BASE_IMAGE=aits/base:latest
ARG BASE_OS_IMAGE=${BASE_IMAGE}
ARG AITS_OVERLAY_IMAGE=scratch

FROM ${AITS_OVERLAY_IMAGE} AS aits-overlay
FROM ${BASE_OS_IMAGE}

LABEL org.opencontainers.image.title="AITS Core OSINT" \
      org.opencontainers.image.description="Reconnaissance and OSINT profile (subfinder, dnsx, assetfinder, sherlock, holehe, exiftool)" \
      aits.image.profile="osint"

ENV AITS_IMAGE=osint

# Core OSINT & reconnaissance packages
RUN --mount=type=cache,id=aits-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=aits-apt-lists,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
      nmap \
      whois \
      dnsrecon \
      libimage-exiftool-perl

# Isolated Go reconnaissance binaries in /opt/tools/bin (parallel with shared cache)
RUN --mount=type=cache,id=aits-go-mod,target=/opt/tools/go/pkg/mod,sharing=shared \
    --mount=type=cache,id=aits-go-build,target=/root/.cache/go-build,sharing=shared \
    printf '%s\n' \
      github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
      github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
      github.com/tomnomnom/assetfinder@latest \
      github.com/lc/gau/v2/cmd/gau@latest \
    | xargs -r -P 4 -I {} go install {}

# Isolated Python OSINT tools via uv (shared wheel/Python cache)
RUN --mount=type=cache,id=aits-uv-cache,target=/root/.cache/uv,sharing=shared \
    uv tool install --python 3.12 sherlock-project \
    && uv tool install --python 3.12 holehe \
    && uv tool install --python 3.12 shodan

# Final single-layer AITS runtime overlay (no-op when AITS_OVERLAY_IMAGE=scratch; fast cache-hit stamp with aits/overlay)
COPY --from=aits-overlay / /
