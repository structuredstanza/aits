# AITS Core — Web Application Security Profile (Podman / OCI Containerfile)
# Layered on aits/base:latest with isolated apt, uv tool, and Go binaries.

ARG BASE_IMAGE=aits/base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="AITS Core Web" \
      org.opencontainers.image.description="Web application testing profile (ffuf, nuclei, httpx, feroxbuster, sqlmap)" \
      aits.image.profile="web"

ENV AITS_IMAGE=web

# Core web testing packages from Kali repositories
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap \
      sqlmap \
      nikto \
      whatweb \
      feroxbuster \
      mitmproxy \
      httpie \
      gobuster \
    && rm -rf /var/lib/apt/lists/*

# Isolated Go web tooling compiled directly into /opt/tools/bin
RUN go install github.com/ffuf/ffuf/v2@latest \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install github.com/hahwul/dalfox/v2@latest \
    && go clean -cache -modcache

# Isolated Python web tools via uv (zero dependency collisions)
RUN uv tool install arjun \
    && uv tool install dirsearch \
    && uv cache clean
