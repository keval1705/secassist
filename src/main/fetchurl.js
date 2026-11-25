const { MAX_FETCH_CHARS, FETCH_TIMEOUT_MS } = require('./config');

// De-duped, capped list from a regex that captures one group per match
function collect(source, regex, limit, transform) {
  const seen = new Set();
  let match = regex.exec(source);
  while (match && seen.size < limit) {
    const value = (transform ? transform(match) : match[1])?.trim();
    if (value) {
      seen.add(value);
    }
    match = regex.exec(source);
  }
  return [...seen];
}

// Pulls every small recon detail a pentester would want out of a page
function htmlToText(html) {
  // Comments and inline scripts are kept (they leak paths, creds, versions) — only styles dropped
  const noStyle = html.replace(/<style[\s\S]*?<\/style>/gi, ' ');
  const scriptBodies = collect(noStyle, /<script\b[^>]*>([\s\S]*?)<\/script>/gi, 40).join('\n');
  const noScript = noStyle.replace(/<script[\s\S]*?<\/script>/gi, ' ');

  const title = noScript.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1]?.trim() || '';
  const comments = collect(html, /<!--([\s\S]*?)-->/g, 40, (m) => m[1].replace(/\s+/g, ' ').trim());
  const metas = collect(noScript, /<meta\b[^>]*>/gi, 40, (m) => m[0].replace(/\s+/g, ' ').trim());

  const formTags = collect(noScript, /<(?:form|input|textarea|select|button)\b[^>]*>/gi, 120, (m) => m[0].replace(/\s+/g, ' ').trim());

  const text = noScript
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/\s+/g, ' ')
    .trim();

  // URLs from tag attributes, plus loose ones only from scripts/comments/text (avoids closing-tag noise)
  const attrUrls = collect(noScript, /(?:href|src|action|data-url|formaction)\s*=\s*["']([^"']+)["']/gi, 300);
  const looseHay = `${scriptBodies}\n${comments.join('\n')}\n${text}`;
  const looseUrls = collect(looseHay, /(https?:\/\/[^\s"'<>()]+|\/[a-zA-Z0-9_\-./]{2,}(?:\?[^\s"'<>]*)?)/g, 300, (m) => m[1]);
  const urls = [...new Set([...attrUrls, ...looseUrls])]
    .filter((u) => !/^(mailto|tel|javascript):/i.test(u))
    .slice(0, 300);
  const internal = urls.filter((u) => !/^https?:\/\//i.test(u));
  const external = urls.filter((u) => /^https?:\/\//i.test(u));

  const secretHay = `${noScript}\n${scriptBodies}\n${comments.join('\n')}`;
  const emails = collect(secretHay, /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, 40, (m) => m[0]);
  const secrets = collect(secretHay, /(api[_-]?key|secret|token|password|bearer|aws_access|authorization)\s*[:=]\s*["']?[\w\-./+]{6,}/gi, 20, (m) => m[0].slice(0, 80));

  const section = (heading, items) => (items.length ? `${heading} (${items.length}):\n${items.join('\n')}` : '');
  return [
    title ? `TITLE: ${title}` : '',
    section('META TAGS', metas),
    section('HTML COMMENTS', comments),
    section('FORMS / INPUTS', formTags),
    section('INTERNAL PATHS & ENDPOINTS', internal),
    section('EXTERNAL LINKS', external),
    section('EMAILS', emails),
    secrets.length ? `POSSIBLE SECRETS IN SOURCE (${secrets.length}):\n${secrets.join('\n')}` : '',
    `PAGE TEXT:\n${text}`,
  ].filter(Boolean).join('\n\n');
}

// Fingerprints the stack from headers + cookies + body, with the first move per tech
function fingerprint({ headers, body, cookie }) {
  const hay = `${headers}\n${body}`.toLowerCase();
  const hits = [];
  const add = (label, firstMove) => hits.push(`${label} → first move: ${firstMove}`);

  const has = (needle) => hay.includes(needle);
  if (has('php') || /phpsessid/i.test(cookie) || has('.php')) {
    add('PHP', 'sqlmap on params, test LFI/RFI (?page=), check phpinfo');
  }
  if (has('wp-content') || has('wp-includes') || /wordpress/i.test(hay)) {
    add('WordPress', 'wpscan --enumerate u,vp,vt; check xmlrpc.php');
  }
  if (has('drupal') || has('sites/default')) {
    add('Drupal', 'droopescan / nuclei drupal templates; Drupalgeddon checks');
  }
  if (has('joomla')) {
    add('Joomla', 'joomscan; check /administrator');
  }
  if (has('asp.net') || /asp\.net_sessionid/i.test(cookie) || has('x-aspnet-version') || has('.aspx') || has('__viewstate')) {
    add('ASP.NET / IIS', 'test ViewState (ysoserial.net), .aspx LFI, check /trace.axd');
  }
  if (/jsessionid/i.test(cookie) || has('jsp') || has('tomcat') || has('java')) {
    add('Java / Tomcat', 'check /manager/html default creds, Struts/deserialization (ysoserial)');
  }
  if (/connect\.sid/i.test(cookie) || has('express') || has('__next_data__') || has('_next/')) {
    add('Node.js / Express / Next.js', 'test prototype pollution, SSRF, exposed /_next source maps');
  }
  if (/laravel_session/i.test(cookie) || has('laravel')) {
    add('Laravel', 'check /telescope, .env exposure, APP_KEY deserialization');
  }
  if (has('react') || has('vue') || has('angular')) {
    add('SPA (React/Vue/Angular)', 'map the backend API from JS, test API endpoints directly');
  }
  if (has('cloudflare') || has('akamai') || has('sucuri')) {
    add('WAF/CDN present', 'find origin IP, slow down, use clean payload encodings');
  }
  // Client-side / browser storage — often holds tokens, PII, feature flags
  if (has('localstorage') || has('sessionstorage')) {
    add('Browser storage (localStorage/sessionStorage)', 'open DevTools → Application → Storage; look for JWTs, API keys, PII');
  }
  if (has('indexeddb') || has('opendatabase') || has('websql')) {
    add('Browser DB (IndexedDB/WebSQL)', 'inspect DevTools → Application → IndexedDB for cached data/credentials');
  }
  return hits;
}

async function fetchUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl.trim());
  } catch (err) {
    throw new Error('That does not look like a valid URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Only http:// and https:// URLs can be fetched');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  let res;
  try {
    res = await fetch(url, {
      redirect: 'follow',
      signal: controller.signal,
      headers: { 'User-Agent': 'SecAssist/0.1 (authorized security testing)' },
    });
  } catch (err) {
    throw new Error(err.name === 'AbortError' ? 'Request timed out' : `Could not reach the URL: ${err.message}`);
  } finally {
    clearTimeout(timer);
  }

  const contentType = res.headers.get('content-type') || '';
  const status = `HTTP ${res.status} ${res.statusText}`.trim();

  // Every response header — backend tech, versions and leaks live here
  const allHeaders = [...res.headers.entries()]
    .map(([name, value]) => `${name}: ${value}`)
    .join('\n');

  // Cookie flag gaps the backend disclosed
  const cookie = res.headers.get('set-cookie') || '';
  const cookieNotes = [];
  if (cookie) {
    if (!/httponly/i.test(cookie)) {
      cookieNotes.push('Set-Cookie missing HttpOnly (readable by JS → XSS theft)');
    }
    if (!/secure/i.test(cookie)) {
      cookieNotes.push('Set-Cookie missing Secure (sent over http)');
    }
    if (!/samesite/i.test(cookie)) {
      cookieNotes.push('Set-Cookie missing SameSite (CSRF exposure)');
    }
  }

  // Security headers the backend did NOT send
  const missing = [
    ['content-security-policy', 'CSP'],
    ['x-frame-options', 'X-Frame-Options (clickjacking)'],
    ['strict-transport-security', 'HSTS'],
    ['x-content-type-options', 'X-Content-Type-Options (MIME sniffing)'],
    ['referrer-policy', 'Referrer-Policy'],
  ].filter(([name]) => !res.headers.get(name)).map(([, label]) => label);

  const body = await res.text();
  const stack = fingerprint({ headers: allHeaders, body, cookie });
  const rendered = contentType.includes('html') ? htmlToText(body) : body;
  const header = `URL: ${url.href}\nSTATUS: ${status}\nCONTENT-TYPE: ${contentType}\n\n`
    + (stack.length ? `DETECTED STACK (tailor the plan to this):\n${stack.join('\n')}\n\n` : 'DETECTED STACK: unclear — fingerprint further with whatweb/wappalyzer.\n\n')
    + `RESPONSE HEADERS:\n${allHeaders}\n`
    + (cookieNotes.length ? `\nCOOKIE WEAKNESSES:\n${cookieNotes.join('\n')}\n` : '')
    + (missing.length ? `\nMISSING SECURITY HEADERS:\n${missing.join('\n')}\n` : '');
  const full = `${header}\n${rendered}`;

  return {
    name: url.host,
    content: full.slice(0, MAX_FETCH_CHARS),
    truncated: full.length > MAX_FETCH_CHARS,
    totalChars: full.length,
  };
}

module.exports = { fetchUrl };
