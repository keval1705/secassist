# SecAssist — Complete Overview

> Offline AI assistant for **authorized** security testing. Runs cybersecurity LLMs locally and drives your own Kali Linux box over SSH, with every command gated behind your approval.

---

## 1. Introduction

SecAssist is a cross-platform desktop application that puts an offline, security-focused AI assistant on your machine. Unlike cloud tools, **no data leaves your computer** — the language model runs locally (via llama.cpp), and the actual security tools run on **your own Kali Linux box** over SSH.

The guiding idea: **the AI decides, your Kali executes, you approve.** The local model is light (it only reasons about the next step); the heavy lifting (nmap, Metasploit, hydra, sqlmap, …) happens on Kali. Every offensive command needs your explicit click, a scope guard blocks out-of-scope targets, and everything is written to an append-only audit log.

**Intended use:** authorized penetration testing, CTF practice, and defensive security education — on systems you own or are explicitly permitted to test.

---

## 2. Architecture

| Layer | Technology | Role |
|---|---|---|
| App shell | Electron (Node.js, JavaScript) | UI + orchestration |
| Model engine | llama.cpp (`llama-server`) | Local LLM inference (CPU; auto-downloaded) |
| Models | GGUF (Foundation-Sec, WhiteRabbitNeo, Qwen-Coder, Lily) | Downloaded in-app from Hugging Face |
| Execution | Your Kali Linux over SSH (OpenSSH, key auth) | Runs the real tools |
| Knowledge | Local BM25 + embeddings index | HackTricks + exploit-db, offline |

**Data flow:** `You → prompt → local model → (tool call) → your approval → Kali runs it → output → model → next step`. Nothing is sent to any third party.

---

## 3. Modes (11)

| Mode | What it does |
|---|---|
| **General** | Security Q&A and explanations |
| **Agent (Kali tools)** | Model autonomously calls tools (`run_on_kali`, `msf_console`, `fetch_url`, `search_kb`) in a loop; you approve each Kali command |
| **Attack Planner** | One best next move + command + success signal + ranked fallbacks |
| **Pentest** | Attack-surface → commands → exploit/privesc → remediation |
| **Web Target** | Paste a URL → exhaustive web test-case checklist (recon → admin panel → DB) |
| **Network & Devices** | IP cameras, WiFi, routers, IoT on your own/lab network |
| **RE / Binary** | Reverse engineering: binaries, firmware, APK, malware static/dynamic |
| **Log Analyzer** | Suspicious events, severity, MITRE ATT&CK mapping |
| **OWASP Code Audit** | OWASP Top 10 + CWE findings with fixed code |
| **Defensive Scripts** | Read-only-by-default Python/Bash automation |
| **CTF Tutor** | Concept-first teaching, hints before walkthroughs |

The app **auto-routes** models: Agent mode prefers a tool-calling model (Qwen-Coder); analysis modes prefer a security model (Foundation-Sec).

---

## 4. Features

**Recon & attack**
- Adaptive recon chain: `nmap → gobuster/nikto → DB/NoSQL/camera-IoT` enumeration based on open services
- URL fetch with recon-grade extraction: headers, detected stack, forms, params, comments, secrets, client-side storage
- Scan import (nmap XML / nuclei JSONL) with auto CVE/exploit leads
- Scheduled re-scan with change diffing
- Pivoting command generator (chisel / ligolo / ssh)

**Exploitation & post-ex**
- Metasploit RPC tool (`msfrpcd`) for structured module workflows
- Loot store: auto-captures creds/hashes/tokens; one-click hashcat
- Reverse-shell generator (10 payloads + listeners + TTY upgrade)
- Privilege-escalation parser (linpeas → ranked findings)

**Knowledge & intelligence**
- Offline RAG: HackTricks + exploit-db, hybrid keyword + semantic search (auto-download)
- Self-learning: remembers what worked/failed per target, feeds it back
- CVE enrichment, MITRE ATT&CK mapping

**Safety & output**
- Scope guard (allow-list of target IPs/CIDRs), append-only audit log
- Every offensive command requires explicit approval; commands never auto-run
- Verification loop: judges success/failure so the agent retries/falls back reliably
- Markdown + PDF engagement reports; YARA/Sigma detection-rule generation
- Multi-target projects (isolated loot/notes/RAG per engagement)

**Integration**
- Standalone MCP server — expose the Kali tools to Claude Desktop / Claude Code
- Target screenshots (headless)
- Portable storage: data auto-stored on the largest drive

---

## 5. Testing status (honest)

**✅ Proven (tested this build)**
- App boots clean on Windows (no console errors), every build
- Local chat + token streaming (real engine)
- Windows installer builds: `SecAssist Setup 0.1.0.exe` (116 MB, valid PE32)
- Every logic module unit-tested: recon chain, RAG (keyword + hybrid/embeddings with mock vectors), scope guard, audit, loot extraction, hash detection, verify (9/9), scan parser, report MD+PDF, pivot, scandiff, projects, CVE, privesc, detectrules, MCP server (stdio), scheduler
- Agent tool-calling **pipeline** works (a tool-trained model emits real `tool_calls`)
- Model auto-route, multi-target isolation, screenshot capture

**⚠️ Model finding**
- Security chat models (Foundation-Sec 8B, WhiteRabbitNeo 7B) give strong **text** but do **not** reliably emit structured tool calls in llama.cpp (agent score 1–2/10). Reliable agentic tool-calling needs a **function-calling-trained model (Qwen2.5-Coder)**. Use security models for analysis/planner modes.

**❌ Not yet proven (needs hardware / real target)**
- Real Kali SSH execution against an actual Kali box (only "not-configured" and "unreachable" paths tested)
- Metasploit against real `msfrpcd` (only mock tested)
- Full end-to-end pentest against a real authorized target
- macOS / Linux runtime; the `.dmg`/`.AppImage` installers
- Real external-URL fetch (blocked in the sandboxed dev environment; expected to work on a normal network)

**Bottom line:** a solid, individually-tested foundation with a working installer; the real-world pentest loop (real Kali + real target + a tool-calling model) is the remaining proof.

---

## 6. Install & run

**From source**
```bash
npm install
npm start
```

**Installed app:** run `dist/SecAssist Setup 0.1.0.exe` (built with `npm run dist`).

**First run:** the app downloads the llama.cpp engine (~25 MB) and the model you choose. Set up Kali SSH + scope in **Settings** before using the runner.

---

## 7. Legal

For use **only** on systems you own or are explicitly authorized in writing to test. Commands never auto-run; a scope guard and audit log are built in. See [`LICENSE`](../LICENSE) for the MIT license and authorized-use terms. The authors accept no liability for misuse.
