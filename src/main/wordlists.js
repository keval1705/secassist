// Catalog of common wordlist file paths on a standard Kali Linux install.
// Reference data only (SecLists, dirb, dirbuster, rockyou, amass) for UI quick-pick.

const WORDLISTS = [
  // Directories / Files
  {
    category: "Directories/Files",
    name: "dirb common",
    path: "/usr/share/wordlists/dirb/common.txt",
    note: "~4.6k entries; fast first pass for web content discovery",
  },
  {
    category: "Directories/Files",
    name: "dirb big",
    path: "/usr/share/wordlists/dirb/big.txt",
    note: "~20k entries; broader dirb sweep when common.txt is empty",
  },
  {
    category: "Directories/Files",
    name: "dirb small",
    path: "/usr/share/wordlists/dirb/small.txt",
    note: "~960 entries; quick smoke test of a target",
  },
  {
    category: "Directories/Files",
    name: "dirbuster directory-list 2.3 medium",
    path: "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    note: "~220k entries; classic gobuster/ffuf dir list",
  },
  {
    category: "Directories/Files",
    name: "raft medium directories",
    path: "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    note: "SecLists real-world dirs; install seclists if missing",
  },
  {
    category: "Directories/Files",
    name: "raft medium files",
    path: "/usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt",
    note: "SecLists real-world filenames; install seclists if missing",
  },
  {
    category: "Directories/Files",
    name: "SecLists web common",
    path: "/usr/share/seclists/Discovery/Web-Content/common.txt",
    note: "SecLists common web paths; install seclists if missing",
  },

  // Passwords
  {
    category: "Passwords",
    name: "rockyou",
    path: "/usr/share/wordlists/rockyou.txt",
    note: "~14M passwords; may ship gzipped as rockyou.txt.gz (gunzip first)",
  },
  {
    category: "Passwords",
    name: "10k most common",
    path: "/usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt",
    note: "Top 10k passwords; fast credential spray; install seclists if missing",
  },
  {
    category: "Passwords",
    name: "rockyou-75",
    path: "/usr/share/seclists/Passwords/Leaked-Databases/rockyou-75.txt",
    note: "rockyou subset (len>=8, complex); install seclists if missing",
  },
  {
    category: "Passwords",
    name: "default passwords",
    path: "/usr/share/seclists/Passwords/Default-Credentials/default-passwords.txt",
    note: "Vendor default creds; install seclists if missing",
  },
  {
    category: "Passwords",
    name: "xato 1M passwords",
    path: "/usr/share/seclists/Passwords/xato-net-10-million-passwords-1000000.txt",
    note: "Top 1M from the xato 10M corpus; install seclists if missing",
  },

  // Usernames
  {
    category: "Usernames",
    name: "top usernames shortlist",
    path: "/usr/share/seclists/Usernames/top-usernames-shortlist.txt",
    note: "~17 high-hit usernames; quick login enum; install seclists if missing",
  },
  {
    category: "Usernames",
    name: "names",
    path: "/usr/share/seclists/Usernames/Names/names.txt",
    note: "~10k first/last names; install seclists if missing",
  },

  // Subdomains
  {
    category: "Subdomains",
    name: "subdomains top1million 5000",
    path: "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    note: "Top 5k DNS names; fast subdomain brute; install seclists if missing",
  },
  {
    category: "Subdomains",
    name: "subdomains top1million 110000",
    path: "/usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt",
    note: "Top 110k DNS names; deeper brute; install seclists if missing",
  },
  {
    category: "Subdomains",
    name: "amass all",
    path: "/usr/share/wordlists/amass/all.txt",
    note: "Only present if amass is installed; not a default Kali file",
  },

  // Fuzzing / Params
  {
    category: "Fuzzing/Params",
    name: "burp parameter names",
    path: "/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt",
    note: "~2.5k HTTP param names; param fuzzing; install seclists if missing",
  },
  {
    category: "Fuzzing/Params",
    name: "LFI Jhaddix",
    path: "/usr/share/seclists/Fuzzing/LFI/LFI-Jhaddix.txt",
    note: "LFI path traversal payloads; install seclists if missing",
  },
  {
    category: "Fuzzing/Params",
    name: "Generic SQLi",
    path: "/usr/share/seclists/Fuzzing/SQLi/Generic-SQLi.txt",
    note: "Generic SQL injection payloads; install seclists if missing",
  },
  {
    category: "Fuzzing/Params",
    name: "XSS Jhaddix",
    path: "/usr/share/seclists/Fuzzing/XSS/XSS-Jhaddix.txt",
    note: "XSS payload set; install seclists if missing",
  },

  // API
  {
    category: "API",
    name: "API endpoints",
    path: "/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt",
    note: "Common REST API paths; install seclists if missing",
  },
];

// Distinct category names in first-seen order.
function categories() {
  const seen = [];
  WORDLISTS.forEach((entry) => {
    const cat = entry?.category;
    if (cat && seen.indexOf(cat) === -1) {
      seen.push(cat);
    }
  });
  return seen;
}

// Entries for a category, case-insensitive; unknown category -> [].
function byCategory(category) {
  if (typeof category !== "string") {
    return [];
  }
  const target = category.toLowerCase();
  return WORDLISTS.filter((entry) => entry?.category?.toLowerCase() === target);
}

// Entries whose name/path/category/note contains the query, case-insensitive.
function search(query) {
  if (typeof query !== "string") {
    return [];
  }
  const needle = query.trim().toLowerCase();
  if (needle === "") {
    return WORDLISTS.slice();
  }
  return WORDLISTS.filter((entry) => {
    const haystack = [entry?.name, entry?.path, entry?.category, entry?.note]
      .join(" ")
      .toLowerCase();
    return haystack.indexOf(needle) !== -1;
  });
}

module.exports = { WORDLISTS, categories, byCategory, search };
