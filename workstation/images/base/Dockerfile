# AITS Core — Base Image (Podman / OCI Containerfile)
# Multi-stage build with split stable OS base (`base-os`) and single-layer AITS runtime overlay (`runtime`).
# Build context: repo root (.)

ARG GO_VERSION=1.24
ARG INSTALL_DESKTOP=false

# ---------------------------------------------------------------------------
# Stage 1: Build static AITS container binaries and assemble /overlay tree in one stage
# ---------------------------------------------------------------------------
FROM public.ecr.aws/docker/library/golang:${GO_VERSION}-bookworm AS hist-builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /build
COPY . /build

RUN --mount=type=cache,id=aits-go-build,target=/root/.cache/go-build,sharing=shared \
    set -eu; \
    GOOS_VAL="${TARGETOS:-linux}"; \
    GOARCH_VAL="${TARGETARCH:-$(go env GOARCH)}"; \
    mkdir -p /overlay/usr/local/bin /overlay/etc/aits /overlay/etc/fish/completions /overlay/root/.config/fish; \
    (cd /build/workstation && CGO_ENABLED=0 GOOS="$GOOS_VAL" GOARCH="$GOARCH_VAL" go build -trimpath -ldflags="-s -w" -o /overlay/usr/local/bin/aits-hist ./cmd/aits-hist) & p1=$!; \
    (cd /build/sentinel && CGO_ENABLED=0 GOOS="$GOOS_VAL" GOARCH="$GOARCH_VAL" go build -trimpath -ldflags="-s -w" -o /overlay/usr/local/bin/aits-trace ./cmd/aits-trace) & p2=$!; \
    (cd /build/opsec && CGO_ENABLED=0 GOOS="$GOOS_VAL" GOARCH="$GOARCH_VAL" go build -trimpath -ldflags="-s -w" -o /overlay/usr/local/bin/aits-oracle ./cmd/aits-oracle) & p3=$!; \
    wait "$p1" && wait "$p2" && wait "$p3"; \
    ln -sf /usr/local/bin/aits-hist /overlay/usr/local/bin/aih; \
    cp /build/workstation/images/base/entrypoint.sh /overlay/usr/local/bin/aits-entrypoint.sh; \
    cp /build/workstation/images/base/aits-topbar /overlay/usr/local/bin/aits-topbar; \
    cp /build/workstation/images/base/aits-net /overlay/usr/local/bin/aits-net; \
    cp /build/workstation/images/base/aits-skew /overlay/usr/local/bin/aits-skew; \
    cp /build/workstation/images/base/zshrc /overlay/etc/aits/zshrc; \
    cp /build/workstation/images/base/config.fish /overlay/etc/aits/config.fish; \
    cp /build/workstation/images/base/fish_history.seed /overlay/etc/aits/fish_history.seed; \
    cp /build/workstation/images/base/tmux.conf /overlay/etc/aits/tmux.conf; \
    cp /build/workstation/images/base/fish/completions/*.fish /overlay/etc/fish/completions/; \
    cp /build/sentinel/hooks/sentinel.zsh /overlay/etc/aits/sentinel.zsh; \
    cp /build/sentinel/hooks/sentinel.bash /overlay/etc/aits/sentinel.bash; \
    cp /build/sentinel/profiles/default-triggers.yml /overlay/etc/aits/default-triggers.yml; \
    cp /overlay/etc/aits/zshrc /overlay/root/.zshrc; \
    cp /overlay/etc/aits/config.fish /overlay/root/.config/fish/config.fish; \
    cp /overlay/etc/aits/tmux.conf /overlay/root/.tmux.conf; \
    chmod 0755 /overlay/usr/local/bin/aits-hist /overlay/usr/local/bin/aits-oracle /overlay/usr/local/bin/aits-trace \
      /overlay/usr/local/bin/aits-entrypoint.sh /overlay/usr/local/bin/aits-topbar /overlay/usr/local/bin/aits-net /overlay/usr/local/bin/aits-skew; \
    chmod 0644 /overlay/etc/aits/* /overlay/etc/fish/completions/*.fish /overlay/root/.zshrc /overlay/root/.tmux.conf /overlay/root/.config/fish/config.fish

# ---------------------------------------------------------------------------
# Stage 2: Grab uv (multi-arch static binary) for isolated Python tool envs
# ---------------------------------------------------------------------------
FROM ghcr.io/astral-sh/uv:latest AS uv-bin

# ---------------------------------------------------------------------------
# Stage 3: Stable Kali OS base (`--target base-os`) — never invalidated by AITS code/script edits
# ---------------------------------------------------------------------------
FROM docker.io/kalilinux/kali-rolling AS base-os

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

# Keep downloaded .deb packages in the transient apt cache mount (never committed to final layers)
RUN rm -f /etc/apt/apt.conf.d/docker-clean \
    && printf 'Binary::apt::APT::Keep-Downloaded-Packages "true";\n' > /etc/apt/apt.conf.d/keep-cache

# Core operator shell, networking, VPN, recording, Python, and Go toolchains
RUN --mount=type=cache,id=aits-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=aits-apt-lists,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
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
    && if [ -x /usr/bin/fdfind ] && [ ! -e /usr/local/bin/fd ]; then \
         ln -s /usr/bin/fdfind /usr/local/bin/fd; \
       fi

# Optional containerized desktop layer (XFCE + TigerVNC + noVNC)
RUN --mount=type=cache,id=aits-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=aits-apt-lists,target=/var/lib/apt/lists,sharing=locked \
    if [ "${INSTALL_DESKTOP}" = "true" ]; then \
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
        fonts-dejavu-core; \
    fi

# Install uv / uvx, directory hierarchy, PATH hygiene, and default fish shell
COPY --from=uv-bin /uv /uvx /usr/local/bin/
RUN chmod 0755 /usr/local/bin/uv /usr/local/bin/uvx \
    && mkdir -p \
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
      /root/.config/fish \
    && chmod 0755 /opt/tools/bin /var/log/aits /var/lib/aits /var/run/aits \
    && printf 'export PATH="/opt/tools/bin:$PATH"\n' > /etc/profile.d/aits-path.sh \
    && chmod 0644 /etc/profile.d/aits-path.sh \
    && chsh -s /usr/bin/fish root

WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/aits-entrypoint.sh"]
CMD ["keepalive"]

# ---------------------------------------------------------------------------
# Stage 4: Tiny scratch overlay target (`--target aits-overlay`) for 1-layer stamping onto all profiles
# ---------------------------------------------------------------------------
FROM scratch AS aits-overlay
COPY --from=hist-builder /overlay /

# ---------------------------------------------------------------------------
# Stage 5: Fast-changing AITS runtime overlay (default build target: aits/base:latest)
# ---------------------------------------------------------------------------
FROM base-os AS runtime
COPY --from=hist-builder /overlay /
