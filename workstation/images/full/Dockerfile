# AITS Core — Full Profile (Web + AD + OSINT Superset, Podman / OCI Containerfile)
# Layered cleanly on aits/base:latest with isolated apt, uv tool, and Go binaries.

ARG BASE_IMAGE=aits/base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="AITS Core Full" \
      org.opencontainers.image.description="Full offensive security superset (web + ad + osint)" \
      aits.image.profile="full"

ENV AITS_IMAGE=full

# Combined system packages (Web + AD + OSINT)
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap \
      sqlmap \
      nikto \
      whatweb \
      feroxbuster \
      mitmproxy \
      httpie \
      gobuster \
      smbclient \
      ldap-utils \
      krb5-user \
      evil-winrm \
      responder \
      libkrb5-dev \
      gcc \
      python3-dev \
      whois \
      dnsrecon \
      libimage-exiftool-perl \
    && rm -rf /var/lib/apt/lists/*

# Combined isolated Go binaries into /opt/tools/bin
RUN go install github.com/ffuf/ffuf/v2@latest \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install github.com/hahwul/dalfox/v2@latest \
    && go install github.com/jpillora/chisel@latest \
    && go install github.com/nicocha30/ligolo-ng/cmd/proxy@latest \
    && go install github.com/nicocha30/ligolo-ng/cmd/agent@latest \
    && mv /opt/tools/bin/proxy /opt/tools/bin/ligolo-proxy \
    && mv /opt/tools/bin/agent /opt/tools/bin/ligolo-agent \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
    && go install github.com/tomnomnom/assetfinder@latest \
    && go install github.com/lc/gau/v2/cmd/gau@latest \
    && go clean -cache -modcache

# Combined isolated Python tools via uv (each tool isolated in /opt/tools/uv-tools)
RUN uv tool install arjun \
    && uv tool install dirsearch \
    && uv tool install impacket \
    && uv tool install netexec \
    && uv tool install certipy-ad \
    && uv tool install bloodyad \
    && uv tool install bloodhound \
    && uv tool install sherlock-project \
    && uv tool install holehe \
    && uv tool install shodan \
    && uv cache clean
