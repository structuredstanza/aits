# AITS Core — Base Image (Podman / OCI Containerfile)
# Multi-stage build: compiles aits-hist (Go stdlib-only) and layers on kalilinux/kali-rolling.
# Build context: repo root (.)

ARG GO_VERSION=1.24
ARG INSTALL_DESKTOP=false

# ---------------------------------------------------------------------------
# Stage 1: Build static AITS container binaries (aits-hist, aits-oracle, aits-trace)
# ---------------------------------------------------------------------------
FROM public.ecr.aws/docker/library/golang:${GO_VERSION}-bookworm AS hist-builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /build
COPY pkg/tui /build/pkg/tui
COPY workstation/go.mod /build/workstation/
COPY workstation/internal/history /build/workstation/internal/history
COPY workstation/cmd/aits-hist /build/workstation/cmd/aits-hist
COPY sentinel /build/sentinel
COPY opsec /build/opsec

RUN cd /build/workstation && \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
      go build -trimpath -ldflags="-s -w" -o /out/aits-hist ./cmd/aits-hist && \
    cd /build/sentinel && \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
      go build -trimpath -ldflags="-s -w" -o /out/aits-trace ./cmd/aits-trace && \
    cd /build/opsec && \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" \
      go build -trimpath -ldflags="-s -w" -o /out/aits-oracle ./cmd/aits-oracle

# ---------------------------------------------------------------------------
# Stage 2: Grab uv (multi-arch static binary) for isolated Python tool envs
# ---------------------------------------------------------------------------
FROM ghcr.io/astral-sh/uv:latest AS uv-bin

# ---------------------------------------------------------------------------
# Stage 3: Runtime base image (kalilinux/kali-rolling)
# ---------------------------------------------------------------------------
FROM docker.io/kalilinux/kali-rolling AS runtime

ARG INSTALL_DESKTOP=false

LABEL org.opencontainers.image.title="AITS Core Base" \
      org.opencontainers.image.description="Attacker In The Shell — isolated offensive security base image" \
      org.opencontainers.image.vendor="AITS" \
      aits.image.profile="base"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TERM=xterm-256color \
    AITS_IMAGE=base \
    UV_TOOL_DIR=/opt/tools/uv-tools \
    UV_TOOL_BIN_DIR=/opt/tools/bin \
    UV_PYTHON_INSTALL_DIR=/opt/tools/uv-python \
    GOPATH=/opt/tools/go \
    GOBIN=/opt/tools/bin \
    PATH="/opt/tools/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# Core operator shell, networking, VPN, recording, Python, and Go toolchains
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      wget \
      git \
      gnupg \
      zsh \
      fish \
      tmux \
      fzf \
      ripgrep \
      fd-find \
      jq \
      neovim \
      less \
      file \
      tree \
      unzip \
      xz-utils \
      gzip \
      procps \
      openssh-client \
      openvpn \
      wireguard-tools \
      iproute2 \
      iptables \
      iputils-ping \
      dnsutils \
      netcat-openbsd \
      socat \
      tcpdump \
      proxychains4 \
      faketime \
      asciinema \
      bsdutils \
      python3 \
      python3-venv \
      python3-pip \
      golang-go \
    && rm -rf /var/lib/apt/lists/* \
    && if [ -x /usr/bin/fdfind ] && [ ! -e /usr/local/bin/fd ]; then \
         ln -s /usr/bin/fdfind /usr/local/bin/fd; \
       fi

# Optional containerized desktop layer (XFCE + TigerVNC + noVNC)
RUN if [ "${INSTALL_DESKTOP}" = "true" ]; then \
      apt-get update && apt-get install -y --no-install-recommends \
        xfce4 \
        xfce4-terminal \
        dbus-x11 \
        tigervnc-standalone-server \
        tigervnc-common \
        novnc \
        websockify \
        xauth \
        x11-xserver-utils \
        fonts-dejavu-core \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# Install uv / uvx and static AITS container binaries (aits-hist/aih, aits-oracle, aits-trace)
COPY --from=uv-bin /uv /uvx /usr/local/bin/
COPY --from=hist-builder /out/aits-hist /out/aits-oracle /out/aits-trace /usr/local/bin/
RUN chmod 0755 /usr/local/bin/aits-hist /usr/local/bin/aits-oracle /usr/local/bin/aits-trace /usr/local/bin/uv /usr/local/bin/uvx \
    && ln -sf /usr/local/bin/aits-hist /usr/local/bin/aih

# Create AITS directory hierarchy
RUN mkdir -p \
      /workspace \
      /opt/my-resources \
      /opt/resources \
      /opt/tools/bin \
      /opt/tools/uv-tools \
      /opt/tools/uv-python \
      /opt/tools/go \
      /etc/aits \
      /var/log/aits \
      /var/lib/aits \
      /var/run/aits \
    && chmod 0755 /opt/tools/bin /var/log/aits /var/lib/aits /var/run/aits

# Install entrypoint and operator shell configs
COPY workstation/images/base/entrypoint.sh /usr/local/bin/aits-entrypoint.sh
COPY workstation/images/base/aits-topbar /usr/local/bin/aits-topbar
COPY workstation/images/base/aits-net /usr/local/bin/aits-net
COPY workstation/images/base/aits-skew /usr/local/bin/aits-skew
COPY workstation/images/base/zshrc /etc/aits/zshrc
COPY workstation/images/base/config.fish /etc/aits/config.fish
COPY workstation/images/base/fish_history.seed /etc/aits/fish_history.seed
COPY workstation/images/base/tmux.conf /etc/aits/tmux.conf
COPY workstation/images/base/fish/completions /etc/fish/completions
COPY sentinel/hooks/sentinel.zsh /etc/aits/sentinel.zsh
COPY sentinel/hooks/sentinel.bash /etc/aits/sentinel.bash
COPY sentinel/profiles/default-triggers.yml /etc/aits/default-triggers.yml

RUN chmod 0755 /usr/local/bin/aits-entrypoint.sh /usr/local/bin/aits-topbar /usr/local/bin/aits-net /usr/local/bin/aits-skew \
    && chmod 0644 /etc/aits/sentinel.zsh /etc/aits/sentinel.bash /etc/aits/default-triggers.yml \
    && chmod 0644 /etc/fish/completions/*.fish \
    && printf 'export PATH="/opt/tools/bin:$PATH"\n' > /etc/profile.d/aits-path.sh \
    && chmod 0644 /etc/profile.d/aits-path.sh \
    && mkdir -p /root/.config/fish \
    && cp /etc/aits/zshrc /root/.zshrc \
    && cp /etc/aits/config.fish /root/.config/fish/config.fish \
    && cp /etc/aits/tmux.conf /root/.tmux.conf \
    && chsh -s /usr/bin/fish root

WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/aits-entrypoint.sh"]
CMD ["keepalive"]
