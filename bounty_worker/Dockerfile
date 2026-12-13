FROM registry.fedoraproject.org/fedora:44

RUN dnf -y install --setopt=install_weak_deps=False \
        git make cmake ninja-build \
        gcc gcc-c++ clang lld pkgconf-pkg-config openssl-devel \
        python3 python3-pip python3-pytest \
        rust cargo clippy \
        golang \
        nodejs npm \
        xz bzip2 gzip tar zip unzip \
        curl wget jq ripgrep patch diffutils file binutils procps-ng \
    && dnf clean all \
    && rm -rf /var/cache/dnf/*

# Unprivileged sandbox builder account (UID/GID 1000) isolated from workerd PID 1 (UID 0)
RUN groupadd -g 1000 builder \
    && useradd -m -u 1000 -g 1000 -s /bin/bash builder \
    && mkdir -p /app /work

# Lightweight container-netns egress firewall to isolate builder (uid=1000) from LAN/Host-GW/Tailscale
RUN dnf -y install --setopt=install_weak_deps=False nftables \
    && dnf clean all \
    && rm -rf /var/cache/dnf/*

# Opt-in ephemeral SSH bridge dependencies (trailing layer preserves all upper toolchain caches)
RUN dnf -y install --setopt=install_weak_deps=False openssh-clients sshpass \
    && dnf clean all \
    && rm -rf /var/cache/dnf/*

COPY workerd.py /app/workerd.py
COPY segfault_bridge.py /app/segfault_bridge.py
RUN chmod 0755 /app/workerd.py /app/segfault_bridge.py

WORKDIR /work
EXPOSE 18798

CMD ["python3", "/app/workerd.py"]
