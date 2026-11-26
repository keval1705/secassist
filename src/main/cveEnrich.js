// Offline curated CVE database for SecAssist scan enrichment (no network, no fs).
// Each raw entry carries real, well-known CVE data; severity and url are derived below.

const NVD_BASE = "https://nvd.nist.gov/vuln/detail/";

// Raw curated entries: real CVE IDs only, one-line factual summaries.
const RAW_ENTRIES = [
  {
    cve: "CVE-2021-41773",
    cvss: 7.5,
    product: "Apache httpd",
    versionMatch: "apache httpd 2.4.49",
    summary: "Path traversal in Apache HTTP Server 2.4.49 allowing file disclosure and RCE when mod_cgi is enabled.",
  },
  {
    cve: "CVE-2021-42013",
    cvss: 9.8,
    product: "Apache httpd",
    versionMatch: "apache httpd 2.4.50",
    summary: "Incomplete fix for CVE-2021-41773 in Apache HTTP Server 2.4.50 allowing path traversal and RCE.",
  },
  {
    cve: "CVE-2021-40438",
    cvss: 9.0,
    product: "Apache httpd",
    versionMatch: "apache httpd 2.4.48",
    summary: "SSRF in Apache HTTP Server mod_proxy up to 2.4.48 via a crafted request URI.",
  },
  {
    cve: "CVE-2011-2523",
    cvss: 9.8,
    product: "vsftpd",
    versionMatch: "vsftpd 2.3.4",
    summary: "Backdoor in vsftpd 2.3.4 opening a root shell when a username ending in ':)' is supplied.",
  },
  {
    cve: "CVE-2018-15473",
    cvss: 5.3,
    product: "OpenSSH",
    versionMatch: "openssh",
    summary: "Username enumeration in OpenSSH before 7.7 via differing responses to malformed auth requests.",
  },
  {
    cve: "CVE-2017-7494",
    cvss: 9.8,
    product: "Samba",
    versionMatch: "samba",
    summary: "SambaCry remote code execution via a writable share and loadable client module (3.5.0 to 4.6.4).",
  },
  {
    cve: "CVE-2021-44228",
    cvss: 10,
    product: "Apache Log4j",
    versionMatch: "log4j",
    summary: "Log4Shell JNDI lookup remote code execution in Apache Log4j 2 (2.0-beta9 to 2.14.1).",
  },
  {
    cve: "CVE-2017-0144",
    cvss: 8.1,
    product: "Microsoft SMBv1",
    versionMatch: "microsoft-ds",
    summary: "EternalBlue remote code execution in Microsoft SMBv1 via crafted packets.",
  },
  {
    cve: "CVE-2015-3306",
    cvss: 9.8,
    product: "ProFTPD",
    versionMatch: "proftpd 1.3.5",
    summary: "ProFTPD 1.3.5 mod_copy allows unauthenticated file copy leading to remote code execution.",
  },
  {
    cve: "CVE-2014-0160",
    cvss: 7.5,
    product: "OpenSSL",
    versionMatch: "openssl 1.0.1",
    summary: "Heartbleed memory disclosure in OpenSSL 1.0.1 through 1.0.1f via the TLS heartbeat extension.",
  },
  {
    cve: "CVE-2014-0224",
    cvss: 7.4,
    product: "OpenSSL",
    versionMatch: "openssl 1.0.1",
    summary: "OpenSSL CCS injection allowing a man-in-the-middle to force weak keying material.",
  },
  {
    cve: "CVE-2014-6271",
    cvss: 9.8,
    product: "GNU Bash",
    versionMatch: "bash",
    summary: "Shellshock command injection via crafted environment variables in GNU Bash.",
  },
  {
    cve: "CVE-2018-7600",
    cvss: 9.8,
    product: "Drupal",
    versionMatch: "drupal",
    summary: "Drupalgeddon2 remote code execution in Drupal core 7.x and 8.x via unsanitized form input.",
  },
  {
    cve: "CVE-2012-1823",
    cvss: 7.5,
    product: "PHP-CGI",
    versionMatch: "php/5.3",
    summary: "PHP-CGI query-string argument injection allowing source disclosure and code execution before 5.3.12/5.4.2.",
  },
  {
    cve: "CVE-2017-5638",
    cvss: 10,
    product: "Apache Struts2",
    versionMatch: "struts",
    summary: "Apache Struts2 Jakarta Multipart parser remote code execution via a crafted Content-Type header.",
  },
  {
    cve: "CVE-2020-1938",
    cvss: 9.8,
    product: "Apache Tomcat",
    versionMatch: "apache tomcat",
    summary: "Ghostcat AJP file read and inclusion in Apache Tomcat leading to remote code execution.",
  },
  {
    cve: "CVE-2022-26134",
    cvss: 9.8,
    product: "Atlassian Confluence",
    versionMatch: "confluence",
    summary: "OGNL injection in Atlassian Confluence Server and Data Center allowing unauthenticated RCE.",
  },
  {
    cve: "CVE-2022-22965",
    cvss: 9.8,
    product: "Spring Framework",
    versionMatch: "spring framework",
    summary: "Spring4Shell remote code execution in Spring Framework via data binding on JDK 9+.",
  },
  {
    cve: "CVE-2015-1427",
    cvss: 7.5,
    product: "Elasticsearch",
    versionMatch: "elasticsearch 1.",
    summary: "Elasticsearch Groovy scripting sandbox bypass allowing remote code execution before 1.3.8/1.4.3.",
  },
  {
    cve: "CVE-2018-1000861",
    cvss: 9.8,
    product: "Jenkins",
    versionMatch: "jenkins",
    summary: "Jenkins Stapler remote code execution via crafted URLs reaching unexpected methods.",
  },
  {
    cve: "CVE-2022-0543",
    cvss: 10,
    product: "Redis",
    versionMatch: "redis",
    summary: "Redis Lua sandbox escape on Debian/Ubuntu packaging allowing remote code execution.",
  },
  {
    cve: "CVE-2013-1892",
    cvss: 6.5,
    product: "MongoDB",
    versionMatch: "mongodb",
    summary: "MongoDB nativeHelper.apply allows arbitrary code execution via the REST interface in 2.2.x.",
  },
  {
    cve: "CVE-2017-1001000",
    cvss: 7.5,
    product: "WordPress",
    versionMatch: "wordpress 4.7",
    summary: "WordPress 4.7.0 and 4.7.1 REST API unauthenticated content injection and privilege escalation.",
  },
  {
    cve: "CVE-2017-7269",
    cvss: 9.8,
    product: "Microsoft IIS",
    versionMatch: "microsoft-iis/6.0",
    summary: "Buffer overflow in the WebDAV ScStoragePathFromUrl of Microsoft IIS 6.0 allowing remote code execution.",
  },
  {
    cve: "CVE-2013-2028",
    cvss: 7.5,
    product: "nginx",
    versionMatch: "nginx/1.4.0",
    summary: "Stack buffer overflow in nginx 1.3.9 to 1.4.0 via a crafted chunked Transfer-Encoding request.",
  },
  {
    cve: "CVE-2019-10149",
    cvss: 9.8,
    product: "Exim",
    versionMatch: "exim 4.",
    summary: "Return of the WIZard remote code execution in Exim 4.87 to 4.91 via a crafted recipient address.",
  },
  {
    cve: "CVE-2019-11510",
    cvss: 10,
    product: "Pulse Secure",
    versionMatch: "pulse secure",
    summary: "Pulse Connect Secure unauthenticated arbitrary file read exposing credentials and keys.",
  },
  {
    cve: "CVE-2019-19781",
    cvss: 9.8,
    product: "Citrix ADC",
    versionMatch: "citrix",
    summary: "Path traversal in Citrix ADC and Gateway (NetScaler) allowing unauthenticated remote code execution.",
  },
  {
    cve: "CVE-2018-13379",
    cvss: 9.8,
    product: "Fortinet FortiOS",
    versionMatch: "fortigate",
    summary: "Path traversal in FortiOS SSL VPN allowing unauthenticated download of session files.",
  },
  {
    cve: "CVE-2019-11581",
    cvss: 9.8,
    product: "Atlassian Jira",
    versionMatch: "jira",
    summary: "Server-side template injection in Atlassian Jira allowing remote code execution.",
  },
  {
    cve: "CVE-2021-22205",
    cvss: 10,
    product: "GitLab",
    versionMatch: "gitlab",
    summary: "GitLab unauthenticated remote code execution via an ExifTool image parsing flaw.",
  },
  {
    cve: "CVE-2018-12613",
    cvss: 8.8,
    product: "phpMyAdmin",
    versionMatch: "phpmyadmin 4.8",
    summary: "phpMyAdmin 4.8.x local file inclusion allowing code execution via a crafted request.",
  },
  {
    cve: "CVE-2019-15107",
    cvss: 10,
    product: "Webmin",
    versionMatch: "webmin",
    summary: "Webmin password reset feature command injection allowing unauthenticated remote code execution.",
  },
  {
    cve: "CVE-2019-2725",
    cvss: 9.8,
    product: "Oracle WebLogic",
    versionMatch: "weblogic",
    summary: "Oracle WebLogic Server deserialization in wls9-async allowing unauthenticated remote code execution.",
  },
  {
    cve: "CVE-2019-0193",
    cvss: 8.8,
    product: "Apache Solr",
    versionMatch: "solr",
    summary: "Apache Solr DataImportHandler remote code execution via a crafted dataConfig script.",
  },
  {
    cve: "CVE-2023-46604",
    cvss: 10,
    product: "Apache ActiveMQ",
    versionMatch: "activemq",
    summary: "Apache ActiveMQ OpenWire protocol deserialization allowing unauthenticated remote code execution.",
  },
  {
    cve: "CVE-2021-21972",
    cvss: 9.8,
    product: "VMware vCenter",
    versionMatch: "vcenter",
    summary: "VMware vCenter vSphere Client plugin arbitrary file upload allowing remote code execution.",
  },
  {
    cve: "CVE-2021-26855",
    cvss: 9.8,
    product: "Microsoft Exchange",
    versionMatch: "microsoft exchange",
    summary: "ProxyLogon server-side request forgery in Microsoft Exchange enabling authentication bypass.",
  },
  {
    cve: "CVE-2021-34473",
    cvss: 9.8,
    product: "Microsoft Exchange",
    versionMatch: "microsoft exchange",
    summary: "ProxyShell remote code execution in Microsoft Exchange via Autodiscover path confusion.",
  },
  {
    cve: "CVE-2020-5902",
    cvss: 9.8,
    product: "F5 BIG-IP",
    versionMatch: "big-ip",
    summary: "F5 BIG-IP TMUI path traversal allowing unauthenticated remote code execution.",
  },
  {
    cve: "CVE-2020-11651",
    cvss: 9.8,
    product: "SaltStack",
    versionMatch: "saltstack",
    summary: "SaltStack Salt master authentication bypass in the ClearFuncs handler allowing remote command execution.",
  },
  {
    cve: "CVE-2021-43798",
    cvss: 7.5,
    product: "Grafana",
    versionMatch: "grafana",
    summary: "Grafana plugin path traversal allowing unauthenticated arbitrary local file read.",
  },
  {
    cve: "CVE-2020-7247",
    cvss: 9.8,
    product: "OpenSMTPD",
    versionMatch: "opensmtpd",
    summary: "OpenSMTPD smtp_mailaddr command injection allowing remote code execution as root.",
  },
  {
    cve: "CVE-2019-0708",
    cvss: 9.8,
    product: "Microsoft RDP",
    versionMatch: "ms-wbt-server",
    summary: "BlueKeep use-after-free in Microsoft Remote Desktop Services allowing pre-auth remote code execution.",
  },
];

// Derive severity bucket from a CVSS base score.
function severityFromCvss(cvss) {
  const score = typeof cvss === "number" ? cvss : 0;
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

// Build the exported database: add derived severity and NVD url to each entry.
const CVE_DB = RAW_ENTRIES.map((entry) => ({
  cve: entry?.cve,
  cvss: entry?.cvss,
  severity: severityFromCvss(entry?.cvss),
  product: entry?.product,
  versionMatch: entry?.versionMatch,
  summary: entry?.summary,
  url: NVD_BASE + entry?.cve,
}));

// Return entries whose product (and version when given) match, case-insensitive. Empty args → [].
function lookup({ product, version } = {}) {
  const wantProduct = typeof product === "string" ? product.trim().toLowerCase() : "";
  const wantVersion = typeof version === "string" ? version.trim().toLowerCase() : "";
  if (!wantProduct && !wantVersion) return [];
  return CVE_DB.filter((entry) => {
    const entryProduct = entry?.product?.toLowerCase() || "";
    const entryMatch = entry?.versionMatch?.toLowerCase() || "";
    // product matches either the product label or the version marker
    const productOk = wantProduct ? entryProduct.includes(wantProduct) || entryMatch.includes(wantProduct) : true;
    // version is checked against the version marker
    const versionOk = wantVersion ? entryMatch.includes(wantVersion) : true;
    return productOk && versionOk;
  });
}

// Scan a block of scan output for any entry whose versionMatch appears in it. Non-string → [].
function enrichText(text) {
  if (typeof text !== "string") return [];
  const haystack = text.toLowerCase();
  const seen = {};
  const matches = [];
  CVE_DB.forEach((entry) => {
    const needle = entry?.versionMatch?.toLowerCase() || "";
    const alreadySeen = seen?.[entry?.cve] === true;
    if (needle && haystack.includes(needle) && !alreadySeen) {
      seen[entry.cve] = true;
      matches.push(entry);
    }
  });
  return matches;
}

module.exports = { CVE_DB, lookup, enrichText };
