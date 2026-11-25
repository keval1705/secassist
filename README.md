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

## Install (development)

```bash
npm install
npm start
```

## Build installers

```bash
npm run dist          # current OS
```
CI (`.github/workflows/build.yml`) builds `.exe`, `.dmg`, `.AppImage` and `.deb` on tag push.

## MCP server

A standalone stdio MCP server exposes the Kali tools to any MCP client — see the config snippet in [`src/mcp/mcp-server.js`](src/mcp/mcp-server.js).

## License

[MIT](LICENSE) — with the authorized-use terms above.
