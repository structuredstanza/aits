# AITS Core — Web Application Testing Profile (Podman / OCI Containerfile)
# Layered on aits/base:latest with isolated apt, uv tool, and Go binaries.

ARG BASE_IMAGE=aits/base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="AITS Core Web" \
      org.opencontainers.image.description="Web application testing profile (ffuf, nuclei, httpx, feroxbuster, sqlmap, hydra, wpscan, commix, seclists)" \
      aits.image.profile="web"

ENV AITS_IMAGE=web

# Core web testing, fuzzing, TLS, CMS, and wordlist packages (all verified in Kali Rolling)
RUN apt-get update && apt-get install -y --no-install-recommends \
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
      zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Isolated Go web recon & fuzzing binaries compiled into /opt/tools/bin
RUN go install github.com/ffuf/ffuf/v2@latest \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install github.com/hahwul/dalfox/v2@latest \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    && go clean -cache -modcache

# Isolated Python web tools via uv (Python 3.12 ensures prebuilt wheels incl. lxml)
RUN uv tool install --python 3.12 arjun \
    && uv tool install --python 3.12 dirsearch \
    && uv cache clean
