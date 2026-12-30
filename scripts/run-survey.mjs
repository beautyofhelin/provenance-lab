#!/usr/bin/env node
// Reproducible provenance survey:
// - Top 500 npm packages from wooorm/npm-high-impact (lib/top-download.js)
// - Top 300 PyPI packages from hugovk/top-pypi-packages (top-pypi-packages-30-days.min.json)
//
// Distinguishes:
//   1. Attestation published (metadata/endpoint present)
//   2. Cryptographically verified by Provenance Lab (DSSE + Fulcio chain + Rekor Merkle + signed checkpoint)
//   3. Absent (no attestation published — neutral)
//   4. Errors / rate limits (kept strictly separate from absences)

import { writeFile, mkdir } from "node:fs/promises";
import { verifyNpmPackage } from "../web/core/verify-npm.js";
import { verifyPypiPackage } from "../web/core/verify-pypi.js";
import { loadTrustRoots } from "../web/core/trust-loader.js";

const NPM_SOURCE_URL = "https://cdn.jsdelivr.net/npm/npm-high-impact/lib/top-download.js";
const PYPI_SOURCE_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json";

const NPM_LIMIT = 500;
const PYPI_LIMIT = 300;
const CONCURRENCY = 8;

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function fetchNpmTopList() {
  const res = await fetch(NPM_SOURCE_URL);
  if (!res.ok) throw new Error("Failed to fetch npm-high-impact: HTTP " + res.status);
  const text = await res.text();
  // Extract quoted package names from JS export array
  const names = [];
  const re = /'([^']+)'|"([^"]+)"/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const val = m[1] || m[2];
    if (val && !val.startsWith("./")) names.push(val);
    if (names.length >= NPM_LIMIT) break;
  }
  return names;
}

async function fetchPypiTopList() {
  const res = await fetch(PYPI_SOURCE_URL);
  if (!res.ok) throw new Error("Failed to fetch top-pypi-packages: HTTP " + res.status);
  const json = await res.json();
  return {
    lastUpdate: json.last_update || null,
    names: (json.rows || []).slice(0, PYPI_LIMIT).map((r) => r.project),
  };
}

async function runPool(items, workerFn) {
  const out = new Array(items.length);
  let next = 0;
  let done = 0;
  const run = async () => {
    while (true) {
      const idx = next++;
      if (idx >= items.length) break;
      out[idx] = await workerFn(items[idx], idx);
      done++;
      if (done % 50 === 0 || done === items.length) {
        process.stdout.write("  " + done + "/" + items.length + "\n");
      }
    }
  };
  await Promise.all(Array.from({ length: CONCURRENCY }, run));
  return out;
}

async function checkNpm(name, trust) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      // skipTarball: true verifies registry signature + full SLSA DSSE + Fulcio X.509 chain + Rekor Merkle + checkpoint
      // without downloading 500 tarballs (keeps load polite on npm CDN)
      const res = await verifyNpmPackage({ name, version: "latest", skipTarball: true, trust });
      const cryptoSteps = ["dsse_signature", "fulcio_chain", "rekor_proof"];
      const slsaCryptoOk =
        res.hasSlsaProvenance &&
        cryptoSteps.every((id) => res.steps.find((s) => s.id === id)?.status === "verified");
      const regSigOk = res.steps.find((s) => s.id === "registry_signature")?.status === "verified";
      return {
        name: res.name,
        version: res.version,
        attestationPublished: res.hasSlsaProvenance,
        publishAttestationOnly: !res.hasSlsaProvenance && res.hasPublishAttestation,
        cryptographicallyVerified: slsaCryptoOk,
        registrySigned: regSigOk,
        repo: res.identity?.repository || null,
        workflow: res.identity?.workflowRef ? res.identity.workflowRef.replace(/^https:\/\/github\.com\//, "") : null,
        issuer: res.identity?.issuer || null,
        rekorVersion: res.rekor?.logVersion || null,
        error: null,
      };
    } catch (e) {
      if (attempt === 0 && String(e.message).includes("429")) {
        await sleep(1500);
        continue;
      }
      return {
        name,
        version: null,
        attestationPublished: null,
        publishAttestationOnly: false,
        cryptographicallyVerified: false,
        registrySigned: null,
        repo: null,
        workflow: null,
        issuer: null,
        rekorVersion: null,
        error: e.message,
      };
    }
  }
}

async function checkPypi(name, trust) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await verifyPypiPackage({ name, version: "latest", skipFileDownload: true, trust });
      const cryptoSteps = ["dsse_signature", "fulcio_chain", "rekor_proof"];
      const cryptoOk =
        res.hasAttestation &&
        cryptoSteps.every((id) => res.steps.find((s) => s.id === id)?.status === "verified");
      return {
        name: res.name,
        version: res.version,
        filename: res.filename,
        attestationPublished: res.hasAttestation,
        cryptographicallyVerified: cryptoOk,
        repo: res.identity?.repository || res.publisher?.repository || null,
        workflow: res.identity?.workflowRef ? res.identity.workflowRef.replace(/^https:\/\/github\.com\//, "") : null,
        issuer: res.identity?.issuer || null,
        publisherKind: res.publisher?.kind || null,
        rekorVersion: res.rekor?.logVersion || null,
        error: null,
      };
    } catch (e) {
      if (attempt === 0 && String(e.message).includes("429")) {
        await sleep(1500);
        continue;
      }
      return {
        name,
        version: null,
        filename: null,
        attestationPublished: null,
        cryptographicallyVerified: false,
        repo: null,
        workflow: null,
        issuer: null,
        publisherKind: null,
        rekorVersion: null,
        error: e.message,
      };
    }
  }
}

const trust = await loadTrustRoots();
const measuredAt = new Date().toISOString();

console.log("Fetching popularity lists...");
const [npmNames, pypiInfo] = await Promise.all([fetchNpmTopList(), fetchPypiTopList()]);
console.log("npm list:", npmNames.length, "| PyPI list:", pypiInfo.names.length, "(PyPI last_update:", pypiInfo.lastUpdate + ")");

console.log("\nSurveying " + npmNames.length + " top npm packages...");
const npmItems = await runPool(npmNames, (n) => checkNpm(n, trust));

console.log("\nSurveying " + pypiInfo.names.length + " top PyPI packages...");
const pypiItems = await runPool(pypiInfo.names, (n) => checkPypi(n, trust));

function summarize(items) {
  const errors = items.filter((x) => x.error !== null).length;
  const checked = items.length - errors;
  const published = items.filter((x) => x.error === null && x.attestationPublished === true).length;
  const verified = items.filter((x) => x.error === null && x.cryptographicallyVerified === true).length;
  const publishedNotVerified = published - verified;
  const absent = items.filter((x) => x.error === null && x.attestationPublished === false).length;
  const rekorV2 = items.filter((x) => x.rekorVersion && x.rekorVersion.includes("v2")).length;
  const gitlab = items.filter((x) => x.issuer && x.issuer.toLowerCase().includes("gitlab")).length;
  return { total: items.length, checked, published, verified, publishedNotVerified, absent, errors, rekorV2, gitlab };
}

const dataset = {
  measuredAt,
  method: "Latest version metadata fetched politely (concurrency 8). For every package publishing SLSA (npm) or PEP 740 (PyPI) attestations, full cryptographic verification was run over DSSE PAE, Fulcio X.509 chain to Sigstore TUF root, and Rekor Merkle inclusion proof + signed checkpoint (tarball/wheel binary download skipped during bulk survey to avoid heavy CDN load; subject digest compared against registry metadata). Errors are kept separate from absences.",
  sources: {
    npm: {
      name: "wooorm/npm-high-impact (top downloads)",
      url: "https://github.com/wooorm/npm-high-impact",
      rawUrl: NPM_SOURCE_URL,
      fetchedAt: measuredAt.slice(0, 10),
      count: npmItems.length,
    },
    pypi: {
      name: "hugovk/top-pypi-packages (30-day BigQuery downloads)",
      url: "https://hugovk.github.io/top-pypi-packages/",
      rawUrl: PYPI_SOURCE_URL,
      sourceLastUpdate: pypiInfo.lastUpdate,
      fetchedAt: measuredAt.slice(0, 10),
      count: pypiItems.length,
    },
  },
  summary: {
    npm: summarize(npmItems),
    pypi: summarize(pypiItems),
  },
  npm: npmItems,
  pypi: pypiItems,
};

await mkdir(new URL("../web/data/", import.meta.url), { recursive: true });
await writeFile(
  new URL("../web/data/survey-dataset.json", import.meta.url),
  JSON.stringify(dataset) + "\n"
);

console.log("\n=== SURVEY SUMMARY ===");
console.log("NPM:", JSON.stringify(dataset.summary.npm));
console.log("PYPI:", JSON.stringify(dataset.summary.pypi));
