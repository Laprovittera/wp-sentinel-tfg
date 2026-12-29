#!/usr/bin/env bash
# WP Sentinel - dependency installer and setup checker.
# Detects every engine and installs what can be installed without root.
# Run: ./setup.sh
set -euo pipefail

cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
BIN_DIR="$HOME/.local/bin"

echo "== WP Sentinel setup =="
echo

# ------------------------------------------------------------- python env
if [ ! -d .venv ]; then
  echo "[setup] creating virtual environment (.venv)..."
  "$PY" -m venv .venv
fi
source .venv/bin/activate
echo "[setup] installing python dependencies..."
"$PY" -m pip install --upgrade pip -q
"$PY" -m pip install -q -r requirements.txt

# --------------------------------------------------------------- dotenv
if [ ! -f .env ]; then
  cp .env.example .env
  echo "[setup] created .env from .env.example"
fi

mkdir -p "$BIN_DIR" data reports logs work "$HOME/.local/share/wpsentinel/bin"

# ------------------------------------------------------------- binaries
have() { command -v "$1" >/dev/null 2>&1; }
download() { # name url kind dest
  local name="$1" url="$2" kind="$3" dest="${4:-$BIN_DIR}"
  if [ -x "$dest/$name" ]; then echo "[setup] $name already installed"; return 0; fi
  echo "[setup] downloading $name ..."
  local tmp; tmp="$(mktemp -d)"
  if ! curl -fsSL "$url" -o "$tmp/pkg"; then
    echo "[setup] WARN: could not download $name"; rm -rf "$tmp"; return 1
  fi
  (cd "$tmp" && python3 -c "
import zipfile, tarfile, sys, shutil, os
p='pkg'
if zipfile.is_zipfile(p):
    z=zipfile.ZipFile(p); z.extractall('.')
else:
    tarfile.open(p).extractall('.')
for root,_,files in os.walk('.'):
    if '$name' in files:
        shutil.move(os.path.join(root,'$name'), '$dest/$name'); break
" )
  chmod +x "$dest/$name" 2>/dev/null || true
  rm -rf "$tmp"
  if [ -x "$dest/$name" ]; then echo "[setup] installed $name -> $dest/$name"; fi
}

case "$(uname -m)" in
  x86_64) ARCH=linux_amd64; DARCH=linux-x86_64;;
  aarch64) ARCH=linux_arm64; DARCH=linux-aarch64;;
  *) ARCH=linux_amd64; DARCH=linux-x86_64;;
esac

# Go binary tools (no root needed).
# httpx is kept OUT of ~/.local/bin because the Python `httpx` package also
# ships a `httpx` CLI that would shadow the projectdiscovery binary; the
# engine resolves it via binary_paths.
if ! have nuclei; then download nuclei \
  "https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_3.11.1_${ARCH}.zip" zip || true; fi
if ! have httpx; then download httpx \
  "https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_1.10.0_${ARCH}.zip" zip "$HOME/.local/share/wpsentinel/bin" || true; fi
if ! have katana; then download katana \
  "https://github.com/projectdiscovery/katana/releases/latest/download/katana_1.7.0_${ARCH}.zip" zip || true; fi
if ! have ffuf; then download ffuf \
  "https://github.com/ffuf/ffuf/releases/latest/download/ffuf_2.2.1_${ARCH}.tar.gz" tar || true; fi
if ! have dalfox; then download dalfox \
  "https://github.com/hahwul/dalfox/releases/latest/download/dalfox-v3.2.1-${DARCH}.tar.gz" tar || true; fi

# pip-installable tools
if ! have wafw00f; then pip install -q wafw00f 2>/dev/null || pip install -q --user wafw00f 2>/dev/null || true; fi
if ! have sqlmap; then pip install -q sqlmap 2>/dev/null || pip install -q --user sqlmap 2>/dev/null || true; fi

export PATH="$BIN_DIR:$PATH"

# nuclei templates (needed for real scanning)
if ! have nuclei; then
  echo "[setup] WARN: nuclei not available; templates update skipped"
else
  if [ -d "$HOME/nuclei-templates" ] && [ -n "$(ls -A "$HOME/nuclei-templates" 2>/dev/null)" ]; then
    echo "[setup] nuclei templates already present"
  else
    echo "[setup] cloning nuclei templates (direct git clone is faster than nuclei -update-templates)..."
    rm -rf "$HOME/nuclei-templates"
    if git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git \
         "$HOME/nuclei-templates" >/dev/null 2>&1; then
      echo "[setup] nuclei templates installed"
    else
      echo "[setup] WARN: template clone failed; run 'nuclei -update-templates' manually"
    fi
  fi
fi

echo
echo "[setup] checking dependencies:"
python - <<'PY'
import sys
sys.path.insert(0, '.')
from wpsentinel.engines.registry import installed_status
for e in installed_status():
    if e['builtin']:
        print(f"  OK {e['name']:<14} built-in")
    elif e['installed']:
        print(f"  OK {e['name']:<14} {e['found_version'] or ''}")
    else:
        print(f"  !! {e['name']:<14} NOT INSTALLED - {e['install_hint']}")
PY

echo
echo "== Setup finished. Run ./start.sh =="
