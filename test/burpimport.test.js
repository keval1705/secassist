const test = require('node:test');
const assert = require('node:assert/strict');

const burp = require('../src/main/burpImport');

const BURP_XML = '<issues burpVersion="2023"><issue>'
  + '<name>SQL injection</name><host ip="10.0.0.5">http://10.0.0.5</host><path>/p.php</path>'
  + '<severity>High</severity><confidence>Certain</confidence>'
  + '<issueDetail><![CDATA[param id is injectable]]></issueDetail></issue></issues>';

const ZAP_XML = '<OWASPZAPReport><alertitem>'
  + '<alert>Reflected XSS</alert><riskcode>3</riskcode><riskdesc>High (Medium)</riskdesc>'
  + '<uri>http://10.0.0.5/x</uri><desc>reflected</desc></alertitem></OWASPZAPReport>';

test('detectAndParse reads a Burp XML export', () => {
  const r = burp.detectAndParse(BURP_XML);
  assert.equal(r.format, 'burp');
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].severity, 'high');
  assert.equal(r.findings[0].title, 'SQL injection');
  assert.equal(r.findings[0].source, 'burp');
});

test('detectAndParse reads a ZAP XML export', () => {
  const r = burp.detectAndParse(ZAP_XML);
  assert.equal(r.format, 'zap');
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].severity, 'high');
});

test('unknown/invalid input is safe', () => {
  assert.equal(burp.detectAndParse('hello').format, 'unknown');
  assert.deepEqual(burp.detectAndParse(null).findings, []);
});

test('severity is always a valid bucket', () => {
  const sev = burp.detectAndParse(BURP_XML).findings[0].severity;
  assert.ok(['critical', 'high', 'medium', 'low', 'info', 'unknown'].includes(sev));
});
