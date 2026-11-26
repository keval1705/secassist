// Static OWASP WSTG-based web-app pentest methodology checklist.
// Pure data + helpers: no fs, network, electron, or requires.

const WSTG = [
  {
    id: "INFO",
    name: "Information Gathering",
    items: [
      { id: "WSTG-INFO-01", name: "Conduct Search Engine Discovery for Information Leakage" },
      { id: "WSTG-INFO-02", name: "Fingerprint Web Server" },
      { id: "WSTG-INFO-04", name: "Enumerate Applications on Webserver" },
      { id: "WSTG-INFO-05", name: "Review Webpage Content for Information Leakage" },
      { id: "WSTG-INFO-07", name: "Map Execution Paths Through Application" },
      { id: "WSTG-INFO-08", name: "Fingerprint Web Application Framework" },
      { id: "WSTG-INFO-10", name: "Map Application Architecture" },
    ],
  },
  {
    id: "CONF",
    name: "Configuration & Deployment Management",
    items: [
      { id: "WSTG-CONF-01", name: "Test Network Infrastructure Configuration" },
      { id: "WSTG-CONF-02", name: "Test Application Platform Configuration" },
      { id: "WSTG-CONF-03", name: "Test File Extensions Handling for Sensitive Information" },
      { id: "WSTG-CONF-04", name: "Review Old Backup and Unreferenced Files" },
      { id: "WSTG-CONF-05", name: "Enumerate Infrastructure and Admin Interfaces" },
      { id: "WSTG-CONF-06", name: "Test HTTP Methods" },
      { id: "WSTG-CONF-07", name: "Test HTTP Strict Transport Security" },
    ],
  },
  {
    id: "IDNT",
    name: "Identity Management",
    items: [
      { id: "WSTG-IDNT-01", name: "Test Role Definitions" },
      { id: "WSTG-IDNT-02", name: "Test User Registration Process" },
      { id: "WSTG-IDNT-03", name: "Test Account Provisioning Process" },
      { id: "WSTG-IDNT-04", name: "Testing for Account Enumeration and Guessable User Account" },
      { id: "WSTG-IDNT-05", name: "Testing for Weak or Unenforced Username Policy" },
    ],
  },
  {
    id: "ATHN",
    name: "Authentication",
    items: [
      { id: "WSTG-ATHN-01", name: "Testing for Credentials Transported over an Encrypted Channel" },
      { id: "WSTG-ATHN-02", name: "Testing for Default Credentials" },
      { id: "WSTG-ATHN-03", name: "Testing for Weak Lock Out Mechanism" },
      { id: "WSTG-ATHN-04", name: "Testing for Bypassing Authentication Schema" },
      { id: "WSTG-ATHN-06", name: "Testing for Browser Cache Weaknesses" },
      { id: "WSTG-ATHN-07", name: "Testing for Weak Password Policy" },
      { id: "WSTG-ATHN-09", name: "Testing for Weak Password Change or Reset Functionalities" },
    ],
  },
  {
    id: "ATHZ",
    name: "Authorization",
    items: [
      { id: "WSTG-ATHZ-01", name: "Testing Directory Traversal / File Include" },
      { id: "WSTG-ATHZ-02", name: "Testing for Bypassing Authorization Schema" },
      { id: "WSTG-ATHZ-03", name: "Testing for Privilege Escalation" },
      { id: "WSTG-ATHZ-04", name: "Testing for Insecure Direct Object References" },
    ],
  },
  {
    id: "SESS",
    name: "Session Management",
    items: [
      { id: "WSTG-SESS-01", name: "Testing for Session Management Schema" },
      { id: "WSTG-SESS-02", name: "Testing for Cookies Attributes" },
      { id: "WSTG-SESS-03", name: "Testing for Session Fixation" },
      { id: "WSTG-SESS-04", name: "Testing for Exposed Session Variables" },
      { id: "WSTG-SESS-05", name: "Testing for Cross Site Request Forgery" },
      { id: "WSTG-SESS-06", name: "Testing for Logout Functionality" },
      { id: "WSTG-SESS-07", name: "Testing Session Timeout" },
    ],
  },
  {
    id: "INPV",
    name: "Input Validation",
    items: [
      { id: "WSTG-INPV-01", name: "Testing for Reflected Cross Site Scripting" },
      { id: "WSTG-INPV-02", name: "Testing for Stored Cross Site Scripting" },
      { id: "WSTG-INPV-05", name: "Testing for SQL Injection" },
      { id: "WSTG-INPV-07", name: "Testing for LDAP Injection" },
      { id: "WSTG-INPV-11", name: "Testing for Code Injection" },
      { id: "WSTG-INPV-12", name: "Testing for Command Injection" },
      { id: "WSTG-INPV-18", name: "Testing for Server-side Template Injection" },
      { id: "WSTG-INPV-19", name: "Testing for Server-Side Request Forgery" },
    ],
  },
  {
    id: "ERRH",
    name: "Error Handling",
    items: [
      { id: "WSTG-ERRH-01", name: "Testing for Improper Error Handling" },
      { id: "WSTG-ERRH-02", name: "Testing for Stack Traces" },
    ],
  },
  {
    id: "CRYP",
    name: "Cryptography",
    items: [
      { id: "WSTG-CRYP-01", name: "Testing for Weak Transport Layer Security" },
      { id: "WSTG-CRYP-02", name: "Testing for Padding Oracle" },
      { id: "WSTG-CRYP-03", name: "Testing for Sensitive Information Sent via Unencrypted Channels" },
      { id: "WSTG-CRYP-04", name: "Testing for Weak Encryption" },
    ],
  },
  {
    id: "BUSL",
    name: "Business Logic",
    items: [
      { id: "WSTG-BUSL-01", name: "Test Business Logic Data Validation" },
      { id: "WSTG-BUSL-02", name: "Test Ability to Forge Requests" },
      { id: "WSTG-BUSL-03", name: "Test Integrity Checks" },
      { id: "WSTG-BUSL-04", name: "Test for Process Timing" },
      { id: "WSTG-BUSL-05", name: "Test Number of Times a Function Can Be Used Limits" },
      { id: "WSTG-BUSL-06", name: "Testing for the Circumvention of Work Flows" },
      { id: "WSTG-BUSL-07", name: "Test Defenses Against Application Misuse" },
      { id: "WSTG-BUSL-08", name: "Test Upload of Unexpected File Types" },
      { id: "WSTG-BUSL-09", name: "Test Upload of Malicious Files" },
    ],
  },
  {
    id: "CLNT",
    name: "Client-side",
    items: [
      { id: "WSTG-CLNT-01", name: "Testing for DOM-Based Cross Site Scripting" },
      { id: "WSTG-CLNT-02", name: "Testing for JavaScript Execution" },
      { id: "WSTG-CLNT-03", name: "Testing for HTML Injection" },
      { id: "WSTG-CLNT-04", name: "Testing for Client-side URL Redirect" },
      { id: "WSTG-CLNT-08", name: "Testing for Clickjacking" },
      { id: "WSTG-CLNT-09", name: "Testing WebSockets" },
      { id: "WSTG-CLNT-11", name: "Testing for Cross Origin Resource Sharing" },
      { id: "WSTG-CLNT-13", name: "Testing for Web Messaging" },
    ],
  },
];

// Categories with their item counts.
function categories() {
  return WSTG.map((cat) => ({ id: cat.id, name: cat.name, count: cat.items.length }));
}

// Flat list of every test item, tagged with its category.
function allItems() {
  const flat = [];
  WSTG.forEach((cat) => {
    cat.items.forEach((item) => {
      flat.push({ catId: cat.id, catName: cat.name, id: item.id, name: item.name });
    });
  });
  return flat;
}

// Total number of test items across all categories.
function totalItems() {
  return WSTG.reduce((sum, cat) => sum + cat.items.length, 0);
}

module.exports = { WSTG, categories, allItems, totalItems };
