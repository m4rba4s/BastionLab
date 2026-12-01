FROM mirror.gcr.io/library/python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers \
    DISPLAY=:99

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    xvfb \
    xauth \
    x11vnc \
    websockify \
    novnc \
    procps \
    fonts-liberation \
    fonts-noto-color-emoji \
    fonts-dejavu-core \
    libnss3 \
    libnspr4 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libxkbcommon0 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libasound2 \
    libpango-1.0-0 \
    libcairo2 \
    libxshmfence1 \
    libglib2.0-0 \
    libdbus-1-3 \
    libxcb1 \
    libx11-6 \
    libxext6 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -g 1000 pwuser && useradd -m -u 1000 -g 1000 -s /bin/bash pwuser \
    && mkdir -p /opt/pw-browsers /app \
    && chown -R pwuser:pwuser /opt/pw-browsers /app

RUN pip install --no-cache-dir patchright aiohttp \
    && su - pwuser -c "PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers python3 -m patchright install chromium" \
    && chmod -R a+rX /opt/pw-browsers

COPY --chown=pwuser:pwuser ax_distiller.js stealth_human.py proxy_tap.py browserd.py entrypoint.sh /app/
RUN chmod +x /app/entrypoint.sh /app/browserd.py

USER pwuser
WORKDIR /app
EXPOSE 18796 6080

ENTRYPOINT ["/app/entrypoint.sh"]
