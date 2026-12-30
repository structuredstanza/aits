# AITS Core — Web Application Testing Profile (Podman / OCI Containerfile)
# Layered on stable BASE_OS_IMAGE with AITS binaries/scripts stamped last from AITS_RUNTIME_IMAGE.

ARG BASE_IMAGE=aits/base:latest
ARG BASE_OS_IMAGE=${BASE_IMAGE}
ARG AITS_OVERLAY_IMAGE=scratch

FROM ${AITS_OVERLAY_IMAGE} AS aits-overlay
FROM ${BASE_OS_IMAGE}

LABEL org.opencontainers.image.title="AITS Core Web" \
      org.opencontainers.image.description="Web application testing profile (ffuf, nuclei, httpx, feroxbuster, sqlmap, hydra, wpscan, commix, seclists)" \
      aits.image.profile="web"

ENV AITS_IMAGE=web

# Core web testing, fuzzing, TLS, CMS, and wordlist packages (all verified in Kali Rolling)
RUN --mount=type=cache,id=aits-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=aits-apt-lists,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
      nmap \
      sqlmap \
      nikto \
      whatweb \
      wafw00f \
      feroxbuster \
      gobuster \
      wfuzz \
      commix \
      wpscan \
      xsser \
      mitmproxy \
      httpie \
      hydra \
      patator \
      testssl.sh \
      sslscan \
      sslyze \
      cadaver \
      davtest \
      dnsrecon \
      gowitness \
      seclists \
      libxml2-dev \
      libxslt1-dev \
      zlib1g-dev

# Isolated Go web recon & fuzzing binaries compiled into /opt/tools/bin (parallel with shared cache)
RUN --mount=type=cache,id=aits-go-mod,target=/opt/tools/go/pkg/mod,sharing=shared \
    --mount=type=cache,id=aits-go-build,target=/root/.cache/go-build,sharing=shared \
    printf '%s\n' \
      github.com/ffuf/ffuf/v2@latest \
      github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
      github.com/projectdiscovery/httpx/cmd/httpx@latest \
      github.com/projectdiscovery/katana/cmd/katana@latest \
      github.com/hahwul/dalfox/v2@latest \
      github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
      github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    | xargs -r -P 4 -I {} go install {}

# Isolated Python web tools via uv (Python 3.12 ensures prebuilt wheels incl. lxml)
RUN --mount=type=cache,id=aits-uv-cache,target=/root/.cache/uv,sharing=shared \
    uv tool install --python 3.12 arjun \
    && uv tool install --python 3.12 dirsearch

# Final single-layer AITS runtime overlay (no-op when AITS_OVERLAY_IMAGE=scratch; fast cache-hit stamp with aits/overlay)
COPY --from=aits-overlay / /
