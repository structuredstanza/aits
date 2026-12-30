# AITS Core — Full Profile (Web + AD + Network + Exploitation + OSINT Superset)
# Layered on stable BASE_OS_IMAGE with AITS binaries/scripts stamped last from AITS_RUNTIME_IMAGE.

ARG BASE_IMAGE=aits/base:latest
ARG BASE_OS_IMAGE=${BASE_IMAGE}
ARG AITS_OVERLAY_IMAGE=scratch

FROM ${AITS_OVERLAY_IMAGE} AS aits-overlay
FROM ${BASE_OS_IMAGE}

LABEL org.opencontainers.image.title="AITS Core Full" \
      org.opencontainers.image.description="Full offensive security superset (web + ad + network + exploitation + osint)" \
      aits.image.profile="full"

ENV AITS_IMAGE=full

# Comprehensive Kali Rolling offensive toolset (Web + AD + Network + Brute-force + MITM + DB + OSINT)
RUN --mount=type=cache,id=aits-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=aits-apt-lists,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
      nmap \
      masscan \
      rustscan \
      naabu \
      arp-scan \
      fping \
      hping3 \
      nbtscan \
      ike-scan \
      onesixtyone \
      snmpcheck \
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
      testssl.sh \
      sslscan \
      sslyze \
      cadaver \
      davtest \
      gowitness \
      smbclient \
      smbmap \
      enum4linux-ng \
      ldap-utils \
      krb5-user \
      evil-winrm \
      responder \
      mitm6 \
      netexec \
      coercer \
      krbrelayx \
      python3-lsassy \
      python3-dploot \
      python3-ldapdomaindump \
      sprayhound \
      freerdp3-x11 \
      rdesktop \
      hydra \
      medusa \
      ncrack \
      patator \
      john \
      hashcat \
      metasploit-framework \
      bettercap \
      ettercap-text-only \
      dsniff \
      yersinia \
      dnschef \
      sshuttle \
      goshs \
      seclists \
      whois \
      dnsrecon \
      libimage-exiftool-perl \
      libkrb5-dev \
      libxml2-dev \
      libxslt1-dev \
      zlib1g-dev \
      gcc \
      python3-dev \
    && if [ "$(dpkg --print-architecture)" = "amd64" ]; then \
         apt-get install -y --no-install-recommends odat; \
       fi

# Combined isolated Go binaries into /opt/tools/bin (parallel with shared cache)
RUN --mount=type=cache,id=aits-go-mod,target=/opt/tools/go/pkg/mod,sharing=shared \
    --mount=type=cache,id=aits-go-build,target=/root/.cache/go-build,sharing=shared \
    printf '%s\n' \
      github.com/ffuf/ffuf/v2@latest \
      github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
      github.com/projectdiscovery/httpx/cmd/httpx@latest \
      github.com/projectdiscovery/katana/cmd/katana@latest \
      github.com/hahwul/dalfox/v2@latest \
      github.com/jpillora/chisel@latest \
      github.com/nicocha30/ligolo-ng/cmd/proxy@latest \
      github.com/nicocha30/ligolo-ng/cmd/agent@latest \
      github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
      github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
      github.com/tomnomnom/assetfinder@latest \
      github.com/lc/gau/v2/cmd/gau@latest \
    | xargs -r -P 4 -I {} go install {} \
    && mv /opt/tools/bin/proxy /opt/tools/bin/ligolo-proxy \
    && mv /opt/tools/bin/agent /opt/tools/bin/ligolo-agent

# Combined isolated Python tools via uv (shared wheel/Python cache)
RUN --mount=type=cache,id=aits-uv-cache,target=/root/.cache/uv,sharing=shared \
    uv tool install --python 3.12 arjun \
    && uv tool install --python 3.12 dirsearch \
    && uv tool install --python 3.12 impacket \
    && uv tool install --python 3.12 certipy-ad \
    && uv tool install --python 3.12 bloodyad \
    && uv tool install --python 3.12 bloodhound \
    && uv tool install --python 3.12 donpapi \
    && uv tool install --python 3.12 adidnsdump \
    && uv tool install --python 3.12 sherlock-project \
    && uv tool install --python 3.12 holehe \
    && uv tool install --python 3.12 shodan

# Final single-layer AITS runtime overlay (no-op when AITS_OVERLAY_IMAGE=scratch; fast cache-hit stamp with aits/overlay)
COPY --from=aits-overlay / /
