#!/usr/bin/env node
// Provenance Lab CLI — runs the exact same verification core as the web app.
// Usage:
//   node cli/provenance-lab.mjs npm react@19.3.1
//   node cli/provenance-lab.mjs pypi sigstore@4.6.0
//   node cli/provenance-lab.mjs npm vite@8.4.6 --tamper tarball
//   node cli/provenance-lab.mjs pypi sigstore@4.6.0 --json

import { readFile } from "node:fs/promises";
import { verifyNpmPackage } from "../web/core/verify-npm.js";
import { verifyPypiPackage } from "../web/core/verify-pypi.js";

function usage() {
  console.log(`Provenance Lab CLI — cryptographic origin verifier for npm and PyPI

Usage:
  provenance-lab <npm|pypi> <package[@version]> [options]

Options:
  --file <path>      Verify against a local tarball/wheel file (PyPI)
  --filename <name>  Select a specific PyPI release filename
  --tamper <target>  Simulate tampering: tarball | dssePayload | dsseSignature | certificate | merkleHash | checkpoint | subject
  --json             Print full JSON result
  --help             Show this help

Examples:
  provenance-lab npm react@19.3.1
  provenance-lab npm @babel/core@7.26.0
  provenance-lab pypi sigstore@4.6.0
  provenance-lab npm vite@8.4.6 --tamper tarball
`);
}

const args = process.argv.slice(2);
if (args.length < 2 || args.includes("--help") || args.includes("-h")) {
  usage();
  process.exit(args.includes("--help") || args.includes("-h") ? 0 : 1);
}

const ecosystem = args[0].toLowerCase();
const spec = args[1];
let jsonOut = false;
let tamper = null;
let localFile = null;
let filename = null;

for (let i = 2; i < args.length; i++) {
  if (args[i] === "--json") jsonOut = true;
  else if (args[i] === "--tamper") tamper = args[++i];
  else if (args[i] === "--file") localFile = args[++i];
  else if (args[i] === "--filename") filename = args[++i];
}

const STATUS_BADGE = {
  verified: "[PASS]",
  failed: "[FAIL]",
  not_checked: "[NOT CHECKED]",
  neutral: "[NONE]",
};

try {
  let result;
  if (ecosystem === "npm") {
    result = await verifyNpmPackage(spec, { tamper });
  } else if (ecosystem === "pypi") {
    const localFileBytes = localFile ? new Uint8Array(await readFile(localFile)) : null;
    result = await verifyPypiPackage(spec, { tamper, filename, localFileBytes });
  } else {
    console.error("Unsupported ecosystem: " + ecosystem + " (use 'npm' or 'pypi')");
    process.exit(1);
  }

  if (jsonOut) {
    const clean = { ...result };
    delete clean._cached;
    console.log(JSON.stringify(clean, null, 2));
  } else {
    console.log("");
    console.log(result.ecosystem.toUpperCase() + " " + result.name + "@" + result.version + (result.filename ? " (" + result.filename + ")" : ""));
    console.log("Result: " + result.overallLabel + " (" + result.elapsedMs + " ms)");
    console.log("Note: Provenance verifies build origin, not code safety.");
    console.log("");
    for (const step of result.steps) {
      const badge = STATUS_BADGE[step.status] || "[" + step.status.toUpperCase() + "]";
      console.log("  " + step.number + ". " + badge.padEnd(13) + " " + step.title);
      console.log("                   " + step.summary);
    }
    if (result.publishAttestation?.present) {
      console.log("");
      console.log("  npm publish attestation (separate from SLSA): " + result.publishAttestation.overallStatus.toUpperCase());
      if (result.publishAttestation.rekor?.ok) {
        console.log("    Rekor log #" + result.publishAttestation.rekor.logIndex + " (" + result.publishAttestation.rekor.logVersion + ")");
      }
    }
    if (result.identity?.repository || result.identity?.issuer) {
      console.log("");
      console.log("  Build origin (from verified Fulcio certificate):");
      if (result.identity.repository) console.log("    Repository: " + result.identity.repository);
      if (result.identity.commit) console.log("    Commit:     " + result.identity.commit);
      if (result.identity.workflowRef) console.log("    Workflow:   " + result.identity.workflowRef);
      if (result.identity.issuer) console.log("    Issuer:     " + result.identity.issuer);
    }
    console.log("");
  }

  process.exit(result.overallStatus === "failed" ? 2 : 0);
} catch (err) {
  console.error("Error:", err.message);
  process.exit(1);
}
