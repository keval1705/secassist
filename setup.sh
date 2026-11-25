#!/usr/bin/env bash
# SecAssist one-command setup for Kali / Linux:
# installs Node (if missing), pentest tools, deps, then launches the app.
set -e
cd "$(dirname "$0")"

echo "=== SecAssist setup (Kali/Linux) ==="

# 1. Node.js
if ! command -v node >/dev/null 2>&1; then
  echo "Installing Node.js..."
  sudo apt-get update
  sudo apt-get install -y nodejs npm
fi
echo "Node: $(node -v)"

# 2. Pentest tools + SSH (for the runner; ignore if already present)
echo "Installing tools (nmap, sqlmap, gobuster, openssh)..."
sudo apt-get install -y nmap sqlmap gobuster openssh-server >/dev/null 2>&1 || true
sudo systemctl enable --now ssh >/dev/null 2>&1 || sudo service ssh start >/dev/null 2>&1 || true

# 3. Dependencies
if [ ! -d node_modules ]; then
  echo "Installing app dependencies (one-time)..."
  npm install --no-audit --no-fund
fi

# 4. Launch (Electron needs sandbox off as root on Linux)
echo "Launching SecAssist..."
if [ "$(id -u)" = "0" ]; then
  npm start -- --no-sandbox
else
  npm start
fi
