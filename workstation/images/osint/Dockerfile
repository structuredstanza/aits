# AITS Core — Reconnaissance & OSINT Profile (Podman / OCI Containerfile)
# Layered on aits/base:latest with isolated apt, uv tool, and Go binaries.

ARG BASE_IMAGE=aits/base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="AITS Core OSINT" \
      org.opencontainers.image.description="Reconnaissance and OSINT profile (subfinder, dnsx, assetfinder, sherlock, holehe, exiftool)" \
      aits.image.profile="osint"

ENV AITS_IMAGE=osint

# Core OSINT & reconnaissance packages
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap \
      whois \
      dnsrecon \
      libimage-exiftool-perl \
    && rm -rf /var/lib/apt/lists/*

# Isolated Go reconnaissance binaries in /opt/tools/bin
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    && go install github.com/tomnomnom/assetfinder@latest \
    && go install github.com/lc/gau/v2/cmd/gau@latest \
    && go clean -cache -modcache

# Isolated Python OSINT tools via uv
RUN uv tool install --python 3.12 sherlock-project \
    && uv tool install --python 3.12 holehe \
    && uv tool install --python 3.12 shodan \
    && uv cache clean
