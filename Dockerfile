# WP Sentinel Pro by Pentware - container image
# Builds a Kali-based image and installs the scanners that can be installed
# non-interactively. WPScan / WhatWeb require Ruby and are installed too.
FROM kalilinux/kali-rolling

LABEL org.opencontainers.image.title="WP Sentinel Pro by Pentware" \
      org.opencontainers.image.description="WordPress security scanning platform" \
      org.opencontainers.image.version="2.0.0"

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /opt/wpsentinel

RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    python3 python3-venv python3-pip curl git unzip nmap \
    ruby-full whatweb sqlmap wafw00f openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ProjectDiscovery + ffuf + dalfox binaries
RUN set -eux; \
    ARCH=$(dpkg --print-architecture); \
    BIN=/usr/local/bin; \
    curl -fsSL -o /tmp/n.zip https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_3.11.1_${ARCH}.zip && unzip -o /tmp/n.zip -d /tmp && mv /tmp/nuclei $BIN/; \
    curl -fsSL -o /tmp/h.zip https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_1.10.0_${ARCH}.zip && unzip -o /tmp/h.zip -d /tmp && mv /tmp/httpx $BIN/; \
    curl -fsSL -o /tmp/k.zip https://github.com/projectdiscovery/katana/releases/latest/download/katana_1.7.0_${ARCH}.zip && unzip -o /tmp/k.zip -d /tmp && mv /tmp/katana $BIN/; \
    curl -fsSL -o /tmp/f.tgz https://github.com/ffuf/ffuf/releases/latest/download/ffuf_2.2.1_${ARCH}.tar.gz && tar -xzf /tmp/f.tgz -C /tmp && mv /tmp/ffuf $BIN/; \
    curl -fsSL -o /tmp/d.tgz https://github.com/hahwul/dalfox/releases/latest/download/dalfox-v3.2.1-${ARCH}.tar.gz && tar -xzf /tmp/d.tgz -C /tmp && mv /tmp/dalfox $BIN/; \
    chmod +x $BIN/nuclei $BIN/httpx $BIN/katana $BIN/ffuf $BIN/dalfox; \
    rm -rf /tmp/n.zip /tmp/h.zip /tmp/k.zip /tmp/f.tgz /tmp/d.tgz /tmp/nuclei /tmp/httpx /tmp/katana /tmp/ffuf /tmp/dalfox; \
    gem install wpscan --no-document || true; \
    nuclei -update-templates -silent || true

COPY requirements.txt .
RUN python3 -m venv /opt/wpsentinel/.venv && .venv/bin/pip install --upgrade pip -q && \
    .venv/bin/pip install -q -r requirements.txt

COPY . .

EXPOSE 8000
ENV HOST=0.0.0.0 PORT=8000
CMD ["/bin/bash", "-c", "source .venv/bin/activate && exec python -m wpsentinel.web.backend"]
