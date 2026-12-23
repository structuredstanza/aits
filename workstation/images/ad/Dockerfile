# AITS Core — Active Directory & Internal Network Profile (Podman / OCI Containerfile)
# Layered on aits/base:latest with isolated apt, uv tool, and Go binaries.

ARG BASE_IMAGE=aits/base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.title="AITS Core AD" \
      org.opencontainers.image.description="Active Directory & internal network profile (impacket, netexec, certipy-ad, bloodyad, coercer, krbrelayx, responder, mitm6, ligolo-ng, chisel)" \
      aits.image.profile="ad"

ENV AITS_IMAGE=ad

# Core AD, internal network, coercion, relay, credential, pivoting & discovery packages
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap \
      masscan \
      arp-scan \
      fping \
      nbtscan \
      onesixtyone \
      snmpcheck \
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
      john \
      hashcat \
      sshuttle \
      goshs \
      bettercap \
      ettercap-text-only \
      seclists \
      libkrb5-dev \
      libxml2-dev \
      libxslt1-dev \
      zlib1g-dev \
      gcc \
      python3-dev \
    && rm -rf /var/lib/apt/lists/*

# Isolated Python AD suites via uv (Python 3.12 ensures prebuilt wheels incl. lxml)
RUN uv tool install --python 3.12 impacket \
    && uv tool install --python 3.12 certipy-ad \
    && uv tool install --python 3.12 bloodyad \
    && uv tool install --python 3.12 bloodhound \
    && uv tool install --python 3.12 donpapi \
    && uv tool install --python 3.12 adidnsdump \
    && uv cache clean

# Tunneling & pivoting Go binaries in /opt/tools/bin
RUN go install github.com/jpillora/chisel@latest \
    && go install github.com/nicocha30/ligolo-ng/cmd/proxy@latest \
    && go install github.com/nicocha30/ligolo-ng/cmd/agent@latest \
    && mv /opt/tools/bin/proxy /opt/tools/bin/ligolo-proxy \
    && mv /opt/tools/bin/agent /opt/tools/bin/ligolo-agent \
    && go clean -cache -modcache
