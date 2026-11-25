# SecAssist

Offline AI security assistant for authorized labs. Runs cybersecurity LLMs (Foundation-Sec, WhiteRabbitNeo, Lily, Qwen Coder) locally on Windows, macOS and Linux. Nothing needs to be pre-installed on the user's PC: on first use the app downloads the llama.cpp engine (~25 MB) and the chosen model (2–7.5 GB) into its own data folder.

## Modes
- **Log Analyzer**: suspicious events, severity, MITRE ATT&CK mapping, defensive actions
- **OWASP Code Audit**: OWASP Top 10 (2021) + CWE findings with fixed code
- **Defensive Scripts**: read-only-by-default Python/Bash automation
- **CTF Tutor**: concept-first, hints before walkthroughs
- **General**: security Q&A

Commands suggested by the model are only displayed, never executed.

## Develop
```bash
npm install
npm start
```

## Build installers
Push a `v*` tag (or run the workflow manually). `.github/workflows/build.yml` builds `.exe` (NSIS), `.dmg`, `.AppImage` and `.deb`. The Windows build bundles the current VC++ runtime DLLs, because older `MSVCP140.dll` versions crash llama-server.

## MCP server (use SecAssist's Kali tools from Claude Desktop / Claude Code)
A standalone stdio MCP server exposes `run_on_kali` and `fetch_url` (scope-guarded + audited). Add to your MCP client config:
```json
{
  "mcpServers": {
    "secassist": {
      "command": "node",
      "args": ["D:/Learning/secassist/src/mcp/mcp-server.js"],
      "env": { "SECASSIST_DATA": "D:/SecAssist" }
    }
  }
}
```
`SECASSIST_DATA` is the data folder (where `settings.json` with your SSH host + scope lives). Set it up once in the app, then any MCP client can drive Kali through it.

## Where data lives
`<userData>/SecAssist/engine/<build>` and `<userData>/SecAssist/models`. Engine build is pinned in `src/main/config.js` (`ENGINE_BUILD`).
