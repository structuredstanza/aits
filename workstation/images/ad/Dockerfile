# AITS Core — Active Directory & Internal Network Profile (Podman / OCI Containerfile)
# Layered on stable BASE_OS_IMAGE with AITS binaries/scripts stamped last from AITS_RUNTIME_IMAGE.

ARG BASE_IMAGE=aits/base:latest
ARG BASE_OS_IMAGE=${BASE_IMAGE}
ARG AITS_OVERLAY_IMAGE=scratch

FROM ${AITS_OVERLAY_IMAGE} AS aits-overlay
FROM ${BASE_OS_IMAGE}

LABEL org.opencontainers.image.title="AITS Core AD" \
      org.opencontainers.image.description="Active Directory & internal network profile (impacket, netexec, certipy-ad, bloodyad, coercer, krbrelayx, responder, mitm6, ligolo-ng, chisel)" \
      aits.image.profile="ad"

ENV AITS_IMAGE=ad

# Core AD, internal network, coercion, relay, credential, pivoting & discovery packages
RUN --mount=type=cache,id=aits-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=aits-apt-lists,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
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
      python3-dev

# Isolated Python AD suites via uv (Python 3.12 ensures prebuilt wheels incl. lxml)
RUN --mount=type=cache,id=aits-uv-cache,target=/root/.cache/uv,sharing=shared \
    uv tool install --python 3.12 impacket \
    && uv tool install --python 3.12 certipy-ad \
    && uv tool install --python 3.12 bloodyad \
    && uv tool install --python 3.12 bloodhound \
    && uv tool install --python 3.12 donpapi \
    && uv tool install --python 3.12 adidnsdump

# Tunneling & pivoting Go binaries in /opt/tools/bin (parallel with shared cache)
RUN --mount=type=cache,id=aits-go-mod,target=/opt/tools/go/pkg/mod,sharing=shared \
    --mount=type=cache,id=aits-go-build,target=/root/.cache/go-build,sharing=shared \
    printf '%s\n' \
      github.com/jpillora/chisel@latest \
      github.com/nicocha30/ligolo-ng/cmd/proxy@latest \
      github.com/nicocha30/ligolo-ng/cmd/agent@latest \
    | xargs -r -P 3 -I {} go install {} \
    && mv /opt/tools/bin/proxy /opt/tools/bin/ligolo-proxy \
    && mv /opt/tools/bin/agent /opt/tools/bin/ligolo-agent

# Final single-layer AITS runtime overlay (no-op when AITS_OVERLAY_IMAGE=scratch; fast cache-hit stamp with aits/overlay)
COPY --from=aits-overlay / /
