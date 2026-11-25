// Builds the recon command chain for a target, adapting to what nmap found.

const WEB_PORTS = ['80', '443', '8080', '8000', '8443', '8888'];

function hasOpenPort(nmapOutput, port) {
  return new RegExp(`(^|\\n)\\s*${port}/tcp\\s+open`, 'i').test(nmapOutput || '');
}

function hasService(nmapOutput, service) {
  return new RegExp(`\\b${service}\\b`, 'i').test(nmapOutput || '');
}

// First step is always the service scan; the rest depend on its output
function firstStep(target) {
  return `nmap -sV -sC -Pn -T4 ${target}`;
}

function nextSteps(target, nmapOutput) {
  const steps = [];
  const webOpen = WEB_PORTS.some((p) => hasOpenPort(nmapOutput, p)) || hasService(nmapOutput, 'http');
  const scheme = hasOpenPort(nmapOutput, '443') || hasOpenPort(nmapOutput, '8443') ? 'https' : 'http';

  if (webOpen) {
    steps.push(`whatweb ${scheme}://${target}`);
    steps.push(`gobuster dir -u ${scheme}://${target} -w /usr/share/wordlists/dirb/common.txt -q -k`);
    steps.push(`nikto -h ${scheme}://${target}`);
  }
  if (hasOpenPort(nmapOutput, '21') || hasService(nmapOutput, 'ftp')) {
    steps.push(`nmap --script ftp-anon,ftp-vsftpd-backdoor -p 21 ${target}`);
  }
  if (hasOpenPort(nmapOutput, '445') || hasService(nmapOutput, 'smb') || hasService(nmapOutput, 'microsoft-ds')) {
    steps.push(`enum4linux-ng ${target}`);
    steps.push(`smbclient -L //${target}/ -N`);
  }
  // SQL databases
  if (hasOpenPort(nmapOutput, '3306') || hasService(nmapOutput, 'mysql')) {
    steps.push(`nmap --script mysql-info,mysql-empty-password -p 3306 ${target}`);
  }
  if (hasOpenPort(nmapOutput, '5432') || hasService(nmapOutput, 'postgresql')) {
    steps.push(`nmap --script pgsql-brute -p 5432 ${target}`);
  }
  if (hasOpenPort(nmapOutput, '1433') || hasService(nmapOutput, 'ms-sql')) {
    steps.push(`nmap --script ms-sql-info,ms-sql-empty-password -p 1433 ${target}`);
  }
  if (hasOpenPort(nmapOutput, '1521') || hasService(nmapOutput, 'oracle')) {
    steps.push(`nmap --script oracle-sid-brute -p 1521 ${target}`);
  }

  // NoSQL / key-value / search databases — often exposed with no auth
  if (hasOpenPort(nmapOutput, '27017') || hasService(nmapOutput, 'mongodb')) {
    steps.push(`nmap --script mongodb-info,mongodb-databases -p 27017 ${target}`);
  }
  if (hasOpenPort(nmapOutput, '6379') || hasService(nmapOutput, 'redis')) {
    steps.push(`redis-cli -h ${target} info`);
  }
  if (hasOpenPort(nmapOutput, '11211') || hasService(nmapOutput, 'memcache')) {
    steps.push(`nmap --script memcached-info -p 11211 ${target}`);
  }
  if (hasOpenPort(nmapOutput, '9200') || hasService(nmapOutput, 'elasticsearch')) {
    steps.push(`curl -s http://${target}:9200/_cat/indices?v`);
  }
  if (hasOpenPort(nmapOutput, '5984') || hasService(nmapOutput, 'couchdb')) {
    steps.push(`curl -s http://${target}:5984/_all_dbs`);
  }
  if (hasOpenPort(nmapOutput, '9042') || hasService(nmapOutput, 'cassandra')) {
    steps.push(`nmap --script cassandra-info -p 9042 ${target}`);
  }

  // IP cameras / IoT / remote devices
  if (hasOpenPort(nmapOutput, '554') || hasService(nmapOutput, 'rtsp')) {
    steps.push(`nmap --script rtsp-methods,rtsp-url-brute -p 554 ${target}`);
    steps.push(`cameradar -t ${target}`);
  }
  if (hasOpenPort(nmapOutput, '23') || hasService(nmapOutput, 'telnet')) {
    steps.push(`nmap --script telnet-encryption,telnet-ntlm-info -p 23 ${target}`);
  }
  if (hasOpenPort(nmapOutput, '161') || hasService(nmapOutput, 'snmp')) {
    steps.push(`snmpwalk -v2c -c public ${target}`);
  }
  if (hasOpenPort(nmapOutput, '1900') || hasService(nmapOutput, 'upnp')) {
    steps.push(`nmap --script upnp-info -p 1900 ${target}`);
  }
  if (hasOpenPort(nmapOutput, '8554') || hasService(nmapOutput, 'onvif')) {
    steps.push(`nmap --script http-enum -p 8554,8000,8080 ${target}`);
  }
  return steps;
}

module.exports = { firstStep, nextSteps };
