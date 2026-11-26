// Static CIS Benchmark-style Linux server hardening checklist (defensive).
// Pure data + helpers: no fs, network, electron, or requires.

const CIS = [
  {
    id: "FS",
    name: "Filesystem Configuration",
    items: [
      { id: "CIS-FS-01", name: "Disable unused filesystems (cramfs, squashfs, udf)" },
      { id: "CIS-FS-02", name: "Ensure /tmp is a separate partition" },
      { id: "CIS-FS-03", name: "Ensure nodev, nosuid, noexec options set on /tmp" },
      { id: "CIS-FS-04", name: "Ensure separate partition exists for /var and /var/log" },
      { id: "CIS-FS-05", name: "Ensure nodev, nosuid options set on /home partition" },
      { id: "CIS-FS-06", name: "Ensure sticky bit is set on all world-writable directories" },
      { id: "CIS-FS-07", name: "Disable automounting and USB storage" },
    ],
  },
  {
    id: "UPD",
    name: "Software Updates & Patching",
    items: [
      { id: "CIS-UPD-01", name: "Ensure package manager GPG keys are configured" },
      { id: "CIS-UPD-02", name: "Ensure package manager repositories are configured" },
      { id: "CIS-UPD-03", name: "Ensure automatic security updates are enabled" },
      { id: "CIS-UPD-04", name: "Ensure updates and patches are installed" },
      { id: "CIS-UPD-05", name: "Remove unneeded and legacy packages" },
    ],
  },
  {
    id: "BOOT",
    name: "Secure Boot Settings",
    items: [
      { id: "CIS-BOOT-01", name: "Ensure bootloader password is set" },
      { id: "CIS-BOOT-02", name: "Ensure permissions on bootloader config are configured" },
      { id: "CIS-BOOT-03", name: "Ensure authentication required for single-user mode" },
      { id: "CIS-BOOT-04", name: "Ensure interactive boot is disabled" },
    ],
  },
  {
    id: "PROC",
    name: "Process Hardening",
    items: [
      { id: "CIS-PROC-01", name: "Ensure address space layout randomization (ASLR) is enabled" },
      { id: "CIS-PROC-02", name: "Ensure core dumps are restricted" },
      { id: "CIS-PROC-03", name: "Ensure prelink is not installed" },
      { id: "CIS-PROC-04", name: "Ensure ptrace_scope is restricted" },
      { id: "CIS-PROC-05", name: "Ensure process accounting (acct/psacct) is enabled" },
    ],
  },
  {
    id: "SVC",
    name: "Services",
    items: [
      { id: "CIS-SVC-01", name: "Ensure xinetd is not installed" },
      { id: "CIS-SVC-02", name: "Ensure telnet, rsh and talk clients are not installed" },
      { id: "CIS-SVC-03", name: "Ensure NIS server and client are not installed" },
      { id: "CIS-SVC-04", name: "Ensure tftp server is not installed" },
      { id: "CIS-SVC-05", name: "Ensure Avahi daemon is not enabled" },
      { id: "CIS-SVC-06", name: "Ensure CUPS printing service is removed if unneeded" },
      { id: "CIS-SVC-07", name: "Ensure time synchronization (chrony/ntp) is configured" },
    ],
  },
  {
    id: "NET",
    name: "Network Configuration",
    items: [
      { id: "CIS-NET-01", name: "Ensure IP forwarding is disabled" },
      { id: "CIS-NET-02", name: "Ensure packet redirect sending is disabled" },
      { id: "CIS-NET-03", name: "Ensure source routed packets are not accepted" },
      { id: "CIS-NET-04", name: "Ensure TCP SYN cookies are enabled" },
      { id: "CIS-NET-05", name: "Ensure ICMP redirects are not accepted" },
      { id: "CIS-NET-06", name: "Ensure IPv6 router advertisements are disabled if unused" },
    ],
  },
  {
    id: "FW",
    name: "Firewall",
    items: [
      { id: "CIS-FW-01", name: "Ensure a single firewall utility (nftables/iptables) is in use" },
      { id: "CIS-FW-02", name: "Ensure default deny firewall policy" },
      { id: "CIS-FW-03", name: "Ensure loopback traffic is configured" },
      { id: "CIS-FW-04", name: "Ensure firewall rules exist for all open ports" },
      { id: "CIS-FW-05", name: "Ensure outbound and established connections are configured" },
    ],
  },
  {
    id: "LOG",
    name: "Logging & Auditing",
    items: [
      { id: "CIS-LOG-01", name: "Ensure auditd is installed and enabled" },
      { id: "CIS-LOG-02", name: "Ensure rsyslog is installed and configured" },
      { id: "CIS-LOG-03", name: "Ensure permissions on log files are configured" },
      { id: "CIS-LOG-04", name: "Ensure logs are sent to a remote log host" },
      { id: "CIS-LOG-05", name: "Ensure audit log storage size is configured" },
      { id: "CIS-LOG-06", name: "Ensure logrotate is configured" },
    ],
  },
  {
    id: "ACC",
    name: "Access & Authentication",
    items: [
      { id: "CIS-ACC-01", name: "Ensure password quality is configured (pam_pwquality)" },
      { id: "CIS-ACC-02", name: "Ensure account lockout for failed attempts is configured" },
      { id: "CIS-ACC-03", name: "Ensure SSH PermitRootLogin is disabled" },
      { id: "CIS-ACC-04", name: "Ensure SSH Protocol 2 and strong ciphers are used" },
      { id: "CIS-ACC-05", name: "Ensure SSH MaxAuthTries is set to 4 or less" },
      { id: "CIS-ACC-06", name: "Ensure SSH PermitEmptyPasswords is disabled" },
      { id: "CIS-ACC-07", name: "Ensure sudo commands use logging" },
      { id: "CIS-ACC-08", name: "Ensure password expiration and inactivity policy are configured" },
    ],
  },
  {
    id: "MAINT",
    name: "Maintenance",
    items: [
      { id: "CIS-MAINT-01", name: "Ensure permissions on /etc/passwd are configured" },
      { id: "CIS-MAINT-02", name: "Ensure permissions on /etc/shadow are configured" },
      { id: "CIS-MAINT-03", name: "Ensure no world-writable files exist" },
      { id: "CIS-MAINT-04", name: "Ensure no unowned or ungrouped files exist" },
      { id: "CIS-MAINT-05", name: "Ensure root PATH integrity" },
    ],
  },
];

// Categories with their item counts.
function categories() {
  return CIS.map((cat) => ({ id: cat.id, name: cat.name, count: cat.items.length }));
}

// Flat list of every hardening item, tagged with its category.
function allItems() {
  const flat = [];
  CIS.forEach((cat) => {
    cat.items.forEach((item) => {
      flat.push({ catId: cat.id, catName: cat.name, id: item.id, name: item.name });
    });
  });
  return flat;
}

// Total number of hardening items across all categories.
function totalItems() {
  return CIS.reduce((sum, cat) => sum + cat.items.length, 0);
}

module.exports = { CIS, categories, allItems, totalItems };
