FROM node:24-bookworm

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      xvfb fluxbox x11vnc novnc websockify x11-utils curl && \
    rm -rf /var/lib/apt/lists/*

ENV TZ=America/New_York

WORKDIR /app

COPY package.json yarn.lock .yarnrc.yml ./
RUN corepack enable && yarn install

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      libnspr4 libnss3 libatk1.0-0 libatk-bridge2.0-0 libxkbcommon0 \
      libasound2 libgbm1 libatspi2.0-0 fonts-liberation tzdata && \
    rm -rf /var/lib/apt/lists/*

# Google Chrome stable, pinned for reproducible builds and verified by checksum.
ARG CHROME_VERSION=159.0.8154.112-1
ARG CHROME_SHA256_AMD64=41145cd1d7b45a1e6138cb5dd57af3ceadd500693c011638c9befc8be8cede84
ARG CHROME_SHA256_ARM64=532edb79c34742f2c1a474581ac519c0bcb9fa0a9428e69aa581334e52646d5b

RUN ARCH=$(dpkg --print-architecture) && \
    case "$ARCH" in \
      amd64) CHROME_ARCH=amd64; CHROME_SHA256="$CHROME_SHA256_AMD64" ;; \
      arm64) CHROME_ARCH=arm64; CHROME_SHA256="$CHROME_SHA256_ARM64" ;; \
      *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac && \
    CHROME_DEB="google-chrome-stable_${CHROME_VERSION}_${CHROME_ARCH}.deb" && \
    curl -fsSLO "https://dl.google.com/linux/chrome/deb/pool/main/g/google-chrome-stable/${CHROME_DEB}" && \
    echo "${CHROME_SHA256}  ${CHROME_DEB}" | sha256sum -c - && \
    apt-get update && \
    apt-get install -y --no-install-recommends "./${CHROME_DEB}" && \
    rm -f "./${CHROME_DEB}" && \
    rm -rf /var/lib/apt/lists/*

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      at-spi2-core dbus-x11 python3-pyatspi python3-gi gir1.2-atspi-2.0 && \
    rm -rf /var/lib/apt/lists/*

# Recommended (default, overridable) policy keeps Safe Browsing off for
# ephemeral hunter/classifier browsers while letting the dedicated
# Chrome unsafe-site reporter profile opt in via its own Preferences.
RUN mkdir -p /etc/opt/chrome/policies/recommended && \
    printf '%s' '{"SafeBrowsingEnabled": false}' > /etc/opt/chrome/policies/recommended/safe_browsing.json

COPY docker/entrypoint.sh /app/docker/entrypoint.sh

USER node

ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["sh", "-c", "yarn build && exec node dist/discordBot.js"]
