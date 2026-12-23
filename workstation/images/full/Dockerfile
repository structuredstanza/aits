# AITS Core — Full Profile (Web + AD + Network + Exploitation + OSINT Superset)
# Layered cleanly on aits/base:latest with isolated apt, uv tool, and Go binaries.

ARG BASE_IMAGE=aits/base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="AITS Core Full" \
      org.opencontainers.image.description="Full offensive security superset (web + ad + network + exploitation + osint)" \
      aits.image.profile="full"

ENV AITS_IMAGE=full

# Comprehensive Kali Rolling offensive toolset (Web + AD + Network + Brute-force + MITM + DB + OSINT)
RUN apt-get update && apt-get install -y --no-install-recommends \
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
       fi \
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

# Combined isolated Python tools via uv (Python 3.12 ensures prebuilt wheels incl. lxml)
RUN uv tool install --python 3.12 arjun \
    && uv tool install --python 3.12 dirsearch \
    && uv tool install --python 3.12 impacket \
    && uv tool install --python 3.12 certipy-ad \
    && uv tool install --python 3.12 bloodyad \
    && uv tool install --python 3.12 bloodhound \
    && uv tool install --python 3.12 donpapi \
    && uv tool install --python 3.12 adidnsdump \
    && uv tool install --python 3.12 sherlock-project \
    && uv tool install --python 3.12 holehe \
    && uv tool install --python 3.12 shodan \
    && uv cache clean
