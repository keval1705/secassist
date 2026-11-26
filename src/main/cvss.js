"use strict";

// CVSS v3.1 base-score calculator (offline, pure CommonJS)

// Metric lookup tables
const AV_VALUES = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_VALUES = { L: 0.77, H: 0.44 };
const PR_VALUES_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 };
const PR_VALUES_CHANGED = { N: 0.85, L: 0.68, H: 0.5 };
const UI_VALUES = { N: 0.85, R: 0.62 };
const IMPACT_VALUES = { H: 0.56, L: 0.22, N: 0 };

// Sensible defaults for any missing metric
const DEFAULTS = { AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "N", I: "N", A: "N" };

// Metric metadata for building UI dropdowns
const METRICS = {
  AV: {
    name: "Attack Vector",
    options: [
      { value: "N", label: "Network" },
      { value: "A", label: "Adjacent" },
      { value: "L", label: "Local" },
      { value: "P", label: "Physical" },
    ],
  },
  AC: {
    name: "Attack Complexity",
    options: [
      { value: "L", label: "Low" },
      { value: "H", label: "High" },
    ],
  },
  PR: {
    name: "Privileges Required",
    options: [
      { value: "N", label: "None" },
      { value: "L", label: "Low" },
      { value: "H", label: "High" },
    ],
  },
  UI: {
    name: "User Interaction",
    options: [
      { value: "N", label: "None" },
      { value: "R", label: "Required" },
    ],
  },
  S: {
    name: "Scope",
    options: [
      { value: "U", label: "Unchanged" },
      { value: "C", label: "Changed" },
    ],
  },
  C: {
    name: "Confidentiality Impact",
    options: [
      { value: "H", label: "High" },
      { value: "L", label: "Low" },
      { value: "N", label: "None" },
    ],
  },
  I: {
    name: "Integrity Impact",
    options: [
      { value: "H", label: "High" },
      { value: "L", label: "Low" },
      { value: "N", label: "None" },
    ],
  },
  A: {
    name: "Availability Impact",
    options: [
      { value: "H", label: "High" },
      { value: "L", label: "Low" },
      { value: "N", label: "None" },
    ],
  },
};

// Official CVSS v3.1 "Roundup" — always rounds up at the first decimal
function roundUp(input) {
  const i = Math.round(input * 100000);
  if (i % 10000 === 0) {
    return i / 100000;
  }
  return (Math.floor(i / 10000) + 1) / 10;
}

// Map a base score to a qualitative severity rating
function severityFor(base) {
  if (base <= 0) {
    return "None";
  }
  if (base <= 3.9) {
    return "Low";
  }
  if (base <= 6.9) {
    return "Medium";
  }
  if (base <= 8.9) {
    return "High";
  }
  return "Critical";
}

// Compute base score + severity + vector from a metrics object
function score(metrics) {
  const m = metrics || {};
  const AV = m?.AV ?? DEFAULTS.AV;
  const AC = m?.AC ?? DEFAULTS.AC;
  const PR = m?.PR ?? DEFAULTS.PR;
  const UI = m?.UI ?? DEFAULTS.UI;
  const S = m?.S ?? DEFAULTS.S;
  const C = m?.C ?? DEFAULTS.C;
  const I = m?.I ?? DEFAULTS.I;
  const A = m?.A ?? DEFAULTS.A;

  const scopeUnchanged = S !== "C";

  // Numeric weights, falling back to defaults when an unknown value is passed
  const avWeight = AV_VALUES?.[AV] ?? AV_VALUES[DEFAULTS.AV];
  const acWeight = AC_VALUES?.[AC] ?? AC_VALUES[DEFAULTS.AC];
  const prTable = scopeUnchanged ? PR_VALUES_UNCHANGED : PR_VALUES_CHANGED;
  const prWeight = prTable?.[PR] ?? prTable[DEFAULTS.PR];
  const uiWeight = UI_VALUES?.[UI] ?? UI_VALUES[DEFAULTS.UI];
  const cWeight = IMPACT_VALUES?.[C] ?? IMPACT_VALUES[DEFAULTS.C];
  const iWeight = IMPACT_VALUES?.[I] ?? IMPACT_VALUES[DEFAULTS.I];
  const aWeight = IMPACT_VALUES?.[A] ?? IMPACT_VALUES[DEFAULTS.A];

  // ISC base and scope-dependent impact
  const iscBase = 1 - (1 - cWeight) * (1 - iWeight) * (1 - aWeight);
  let impact = 0;
  if (scopeUnchanged) {
    impact = 6.42 * iscBase;
  } else {
    impact = 7.52 * (iscBase - 0.029) - 3.25 * Math.pow(iscBase - 0.02, 15);
  }

  const exploitability = 8.22 * avWeight * acWeight * prWeight * uiWeight;

  let base = 0;
  if (impact <= 0) {
    base = 0;
  } else if (scopeUnchanged) {
    base = roundUp(Math.min(impact + exploitability, 10));
  } else {
    base = roundUp(Math.min(1.08 * (impact + exploitability), 10));
  }

  const vector = `CVSS:3.1/AV:${AV}/AC:${AC}/PR:${PR}/UI:${UI}/S:${S}/C:${C}/I:${I}/A:${A}`;

  return {
    base,
    severity: severityFor(base),
    vector,
  };
}

// Parse a CVSS:3.1 vector string into metrics then score it; invalid → defaults
function fromVector(vectorString) {
  const metrics = Object.assign({}, DEFAULTS);
  const parts = (typeof vectorString === "string" ? vectorString : "").split("/");

  parts?.forEach((part) => {
    const pair = part?.split(":");
    const key = pair?.[0];
    const value = pair?.[1];
    // Only accept known base metrics with a provided value
    if (key && value && Object.prototype.hasOwnProperty.call(DEFAULTS, key)) {
      metrics[key] = value;
    }
  });

  return score(metrics);
}

module.exports = { score, fromVector, METRICS };
