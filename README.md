# SecAssist

**Offline AI assistant for authorized security testing.** Runs cybersecurity LLMs locally (no cloud, no API keys, nothing leaves your machine) and drives your own Kali Linux box over SSH, with every command gated behind your approval.

> Built for authorized penetration testing, CTF practice, and defensive security education.

---

## ⚠️ Legal & authorized use only

SecAssist is intended **solely** for systems you own or have **explicit written permission** to test. Unauthorized access to computer systems is illegal in most jurisdictions.

- You are responsible for staying within the scope of your engagement.
- The tool never runs an offensive command on its own — **every command requires your explicit approval**, and a built-in scope guard blocks targets outside your allow-list.
- All actions are written to a local, append-only audit log.
- The authors accept no liability for misuse.

By using this software you confirm you have authorization for every target you test.

---

## Features

- **11 assistant modes** — General, Attack Planner, Agent (tool-calling), Pentest, Web Target, Network & Devices, RE / Binary, Log Analyzer, OWASP Code Audit, Defensive Scripts, CTF Tutor.
- **Agent mode** — the model autonomously calls tools (`run_on_kali`, `msf_console`, `fetch_url`, `search_kb`) with streaming output; you approve each Kali command.
- **Kali integration** — SSH runner with per-command approval, auto-detection of 120+ installed tools, Metasploit RPC.
- **Recon chain** — adaptive `nmap → gobuster/nikto → DB/NoSQL/camera-IoT` enumeration.
- **Offline knowledge (RAG)** — HackTricks + exploit-db indexed locally, with hybrid keyword + semantic search.
- **Safety** — scope guard, audit log, authorized-use prompting, commands never auto-run.
- **Loot & post-ex** — auto-captures creds/hashes/tokens, one-click hashcat, reverse-shell generator, pivoting helper.
- **Reporting** — Markdown + PDF engagement reports, YARA/Sigma detection-rule generation.
- **Multi-target projects** — isolated loot/notes/RAG per engagement.
- **Standalone MCP server** — expose the Kali tools to Claude Desktop / Claude Code.
- **Cross-platform** — Windows, macOS, Linux (Electron + llama.cpp).

## Architecture

| Layer | Tech |
|---|---|
| App shell | Electron (Node.js, JavaScript) |
| Model engine | llama.cpp (`llama-server`, CPU; auto-downloaded) |
| Models | GGUF (Foundation-Sec, WhiteRabbitNeo, Lily, Qwen) — downloaded in-app |
| Execution | Your Kali Linux box over SSH (OpenSSH, key auth) |

The local model only **decides** what to do; the heavy lifting (nmap, metasploit, hydra, …) runs on your Kali machine. Nothing is sent to any third party.

## Install & run

**Easiest — one click / one command** (installs Node automatically if missing, then opens the app):
- Double-click **`START.bat`**, or run:
```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1
```

**From source (if you already have Node.js):**
```bash
npm install
npm start
```

## Build installers

```bash
npm run dist          # current OS
```
CI (`.github/workflows/build.yml`) builds `.exe`, `.dmg`, `.AppImage` and `.deb` on tag push.

## Quick start on Kali (everything on one machine)

Kali already ships with nmap, sqlmap, metasploit, gobuster, etc. — so you only need the app.

**1. Install + launch the app (one line):**
```bash
git clone https://github.com/keval1705/secassist && cd secassist && bash setup.sh
```
This installs Node.js (if missing) and the app, then opens it. (Pentest tools are skipped — Kali already has them.)

**2. Set up a local SSH key (one line):**
```bash
ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519 && cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys && sudo service ssh start
```

**3. In SecAssist → Kali SSH settings:**
- Host: `127.0.0.1`
- User: your Kali username (`whoami`)
- Private key: `~/.ssh/id_ed25519`
- Click **Test connection** → then use **Agent (Kali tools)** mode.

That's it — the agent now runs real nmap/sqlmap/metasploit on this machine.

## Setting up Kali (if you don't have it)

SecAssist runs the actual tools on a Kali Linux box over SSH. If you don't have one:

**Windows — one command (WSL):**
```powershell
wsl --install -d kali-linux
```
Then inside Kali, install the tools + SSH and start it:
```bash
sudo apt update && sudo apt -y install openssh-server nmap gobuster sqlmap hydra metasploit-framework
sudo systemctl enable --now ssh
mkdir -p ~/.ssh && echo "<your-public-key>" >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
ip a   # note the Kali IP
```
Generate a key on Windows first if needed: `ssh-keygen -t ed25519`, then paste `~/.ssh/id_ed25519.pub` into the command above.

**Other options:** a Kali VM (VirtualBox/VMware), a Raspberry Pi, or a cloud VM.

In SecAssist → **Kali SSH settings**, enter the host/IP, user (`kali`), and your private key, then **Test connection** — the app auto-detects installed tools.

## MCP server

A standalone stdio MCP server exposes the Kali tools to any MCP client — see the config snippet in [`src/mcp/mcp-server.js`](src/mcp/mcp-server.js).

## License

[MIT](LICENSE) — with the authorized-use terms above.
