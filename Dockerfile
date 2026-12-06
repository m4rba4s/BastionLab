FROM python:3.12-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates curl git libmagic1 \
        openssh-client nmap ncat dnsutils iproute2 iputils-ping whois \
        binutils strace file jq ripgrep sqlite3 tmux procps \
        nodejs npm && \
    rm -rf /var/lib/apt/lists/* && \
    useradd -m -u 1000 nanobot

USER nanobot
ENV PATH="/home/nanobot/.local/bin:$PATH"
RUN pip install --no-cache-dir --user \
        nanobot-ai curl_cffi beautifulsoup4 python-docx \
        capstone unicorn keystone-engine lief pefile pyelftools ROPGadget \
        yara-python z3-solver pycryptodome numpy scipy sympy networkx ziglang \
        tree-sitter tree-sitter-c tree-sitter-cpp tree-sitter-rust tree-sitter-python tree-sitter-go tree-sitter-javascript && \
    printf '#!/bin/sh\nexec python3 -m ziglang "$@"\n' > /home/nanobot/.local/bin/zig && \
    printf '#!/bin/sh\nexec python3 -m ziglang cc "$@"\n' > /home/nanobot/.local/bin/gcc && \
    printf '#!/bin/sh\nexec python3 -m ziglang cc "$@"\n' > /home/nanobot/.local/bin/cc && \
    printf '#!/bin/sh\nexec python3 -m ziglang cc "$@"\n' > /home/nanobot/.local/bin/clang && \
    printf '#!/bin/sh\nexec python3 -m ziglang c++ "$@"\n' > /home/nanobot/.local/bin/g++ && \
    printf '#!/bin/sh\nexec python3 -m ziglang c++ "$@"\n' > /home/nanobot/.local/bin/c++ && \
    printf '#!/bin/sh\nexec python3 -m ziglang c++ "$@"\n' > /home/nanobot/.local/bin/clang++ && \
    printf '#!/bin/sh\nexec python3 -m ziglang cc -target x86_64-windows-gnu "$@"\n' > /home/nanobot/.local/bin/x86_64-w64-mingw32-gcc && \
    printf '#!/bin/sh\nexec python3 -m ziglang c++ -target x86_64-windows-gnu "$@"\n' > /home/nanobot/.local/bin/x86_64-w64-mingw32-g++ && \
    chmod +x /home/nanobot/.local/bin/zig /home/nanobot/.local/bin/gcc /home/nanobot/.local/bin/cc \
             /home/nanobot/.local/bin/clang /home/nanobot/.local/bin/g++ /home/nanobot/.local/bin/c++ \
             /home/nanobot/.local/bin/clang++ /home/nanobot/.local/bin/x86_64-w64-mingw32-gcc \
             /home/nanobot/.local/bin/x86_64-w64-mingw32-g++

# Overlay BastionLab cognitive, affective, working-memory, operational-truth, quota-self-healing & Telegram lockdown extensions into nanobot site-packages
COPY --chown=nanobot:nanobot core_extensions/synapse_redis.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/synapse_redis.py
COPY --chown=nanobot:nanobot core_extensions/affect.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/affect.py
COPY --chown=nanobot:nanobot core_extensions/working_memory.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/working_memory.py
COPY --chown=nanobot:nanobot core_extensions/context.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/context.py
COPY --chown=nanobot:nanobot core_extensions/agent_memory.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/memory.py
COPY --chown=nanobot:nanobot core_extensions/session_manager.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/session/manager.py
COPY --chown=nanobot:nanobot core_extensions/agent_loop.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/loop.py
COPY --chown=nanobot:nanobot core_extensions/agent_runner.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/runner.py
COPY --chown=nanobot:nanobot core_extensions/agent_progress_hook.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/progress_hook.py
COPY --chown=nanobot:nanobot core_extensions/agent_tools_self.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/agent/tools/self.py
COPY --chown=nanobot:nanobot core_extensions/command_builtin.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/command/builtin.py
COPY --chown=nanobot:nanobot core_extensions/key_tier.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/providers/key_tier.py
COPY --chown=nanobot:nanobot core_extensions/quota_doctor.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/providers/quota_doctor.py
COPY --chown=nanobot:nanobot core_extensions/providers_base.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/providers/base.py
COPY --chown=nanobot:nanobot core_extensions/fallback_provider.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/providers/fallback_provider.py
COPY --chown=nanobot:nanobot core_extensions/openai_compat_provider.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/providers/openai_compat_provider.py
COPY --chown=nanobot:nanobot core_extensions/telegram_manifest.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/channels/telegram/manifest.py
COPY --chown=nanobot:nanobot core_extensions/telegram_runtime.py /home/nanobot/.local/lib/python3.12/site-packages/nanobot/channels/telegram/runtime.py

WORKDIR /home/nanobot
# Telegram plugin ставится на старте (nanobot сам доустановит зависимости канала)
CMD ["sh", "-c", "nanobot plugins enable telegram; exec nanobot gateway"]
