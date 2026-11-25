// OpenAI-style tool schemas the local model can call in Agent mode.
// run_on_kali needs the user's approval; fetch_url and search_kb are read-only.
const TOOLS = [
  {
    type: 'function',
    function: {
      name: 'run_on_kali',
      description: 'Run ONE shell command on the authorized Kali host over SSH and get its output. '
        + 'Use real Kali tools (nmap, gobuster, ffuf, nikto, sqlmap, hydra, metasploit, searchsploit, enum4linux, etc.). '
        + 'The user must approve each command before it runs. One command per call, no interactive/long-blocking commands.',
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string', description: 'The exact shell command to run on Kali' },
          purpose: { type: 'string', description: 'One short line: why this command, what you expect' },
          expect: { type: 'string', description: 'A success signal to check for in the output (word or regex), e.g. "open", "200 OK", "root". The result is labelled SUCCESS/FAILED against it so you can retry or fall back.' },
        },
        required: ['command'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'fetch_url',
      description: 'Fetch an http(s) URL and get a recon summary: status, response headers, detected stack, '
        + 'forms/inputs, internal paths, comments and secrets. Read-only, runs immediately.',
      parameters: {
        type: 'object',
        properties: {
          url: { type: 'string', description: 'The http(s) URL to fetch' },
        },
        required: ['url'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'msf_console',
      description: 'Run ONE msfconsole command on the authorized Metasploit RPC (msfrpcd) and get its output. '
        + 'Use it to search/use/configure/run Metasploit modules: e.g. "search type:exploit vsftpd", '
        + '"use exploit/unix/ftp/vsftpd_234_backdoor", "set RHOSTS 10.10.10.5", "set LHOST ...", "run", "sessions -l". '
        + 'Needs the user\'s approval. Targets must be in scope.',
      parameters: {
        type: 'object',
        properties: {
          command: { type: 'string', description: 'One msfconsole command' },
          purpose: { type: 'string', description: 'One short line: why this command' },
        },
        required: ['command'],
      },
    },
  },
  {
    type: 'function',
    function: {
      name: 'search_kb',
      description: 'Search the offline HackTricks / exploit-db knowledge base for techniques, payloads or exploits. '
        + 'Read-only, runs immediately. Use it before guessing a technique or CVE.',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'What to look up, e.g. "wordpress xmlrpc brute force" or "vsftpd 2.3.4"' },
        },
        required: ['query'],
      },
    },
  },
];

module.exports = { TOOLS };
