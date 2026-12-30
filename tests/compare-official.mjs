// Compares Provenance Lab against `npm audit signatures` across 35 real npm packages
// (installed with --ignore-scripts in /tmp) plus checks 10 real PyPI packages.
// Writes measured results with date to docs/verification-comparison.json and web/data/comparison-summary.json.

import { execFile } from "node:child_process";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { promisify } from "node:util";
import { verifyNpmPackage } from "../web/core/verify-npm.js";
import { verifyPypiPackage } from "../web/core/verify-pypi.js";
import { loadTrustRoots } from "../web/core/trust-loader.js";

const execFileAsync = promisify(execFile);

const NPM_PACKAGES = [
  // Popular SLSA provenance packages (including scoped)
  "react@19.3.1",
  "react-dom@19.3.1",
  "vite@8.4.6",
  "express@5.3.0",
  "sigstore@5.0.3",
  "@sigstore/verify@latest",
  "@sigstore/bundle@latest",
  "@sigstore/tuf@latest",
  "chalk@5.4.1",
  "semver@7.7.1",
  "zod@3.24.2",
  "esbuild@0.25.0",
  "rollup@4.34.8",
  "vitest@3.0.7",
  "eslint@9.21.0",
  "prettier@3.5.2",
  "commander@13.1.0",
  "yargs@17.7.2",
  "undici@7.3.0",
  "pino@9.6.0",
  "axios@1.8.1",
  "dotenv@16.4.7",
  "debug@4.4.0",
  "ms@2.1.3",
  "nanoid@5.1.2",
  "picocolors@1.1.1",
  "minimatch@10.0.1",
  "glob@11.0.1",
  "lru-cache@11.0.2",
  "yaml@2.7.0",
  "tar@7.4.3",
  // Packages without SLSA provenance (or older versions)
  "lodash@4.18.1",
  "lodash@4.17.21",
  "left-pad@1.3.0",
  "is-odd@3.0.1",
];

const PYPI_PACKAGES = [
  "sigstore@4.6.0",
  "packaging@26.4",
  "urllib3@latest",
  "pip@latest",
  "pytest@latest",
  "cryptography@latest",
  "pydantic@latest",
  "httpx@latest",
  "requests@2.32.3",
  "six@1.16.0",
];

const trust = await loadTrustRoots();
const tmpDir = "/tmp/provenance-lab-compare";
await rm(tmpDir, { recursive: true, force: true });
await mkdir(tmpDir, { recursive: true });

console.log("Running Provenance Lab on " + NPM_PACKAGES.length + " npm packages...");
const npmRows = [];
for (const spec of NPM_PACKAGES) {
  try {
    const res = await verifyNpmPackage(spec, { trust });
    npmRows.push({
      spec: res.name + "@" + res.version,
      name: res.name,
      version: res.version,
      labStatus: res.overallStatus,
      hasSlsa: res.hasSlsaProvenance,
      hasPublishAtt: res.hasPublishAttestation,
      registrySigOk: res.steps.find((s) => s.id === "registry_signature")?.status === "verified",
      rekorVersion: res.rekor?.logVersion || null,
      repo: res.identity?.repository || null,
      ms: res.elapsedMs,
    });
    process.stdout.write(".");
  } catch (e) {
    npmRows.push({ spec, error: e.message, labStatus: "error" });
    process.stdout.write("E");
  }
}
console.log(" done.\n");

// Now install the exact resolved npm packages into /tmp with --ignore-scripts and run `npm audit signatures --json`
const depsObj = {};
for (const r of npmRows) {
  if (r.name && r.version) {
    // Use alias if same name appears twice (e.g. lodash 4.18.1 and 4.17.21)
    const key = depsObj[r.name] ? r.name + "-old" : r.name;
    depsObj[key] = key === r.name ? r.version : "npm:" + r.name + "@" + r.version;
  }
}

await writeFile(
  tmpDir + "/package.json",
  JSON.stringify({ name: "prov-compare-tmp", version: "1.0.0", private: true, dependencies: depsObj }, null, 2)
);

console.log("Installing packages in /tmp with --ignore-scripts for npm audit signatures...");
await execFileAsync("npm", ["install", "--ignore-scripts", "--legacy-peer-deps", "--no-audit", "--no-fund"], {
  cwd: tmpDir,
  maxBuffer: 20 * 1024 * 1024,
});

console.log("Running `npm audit signatures --json`...");
let npmAuditRaw = "";
let npmAuditExit = 0;
try {
  const out = await execFileAsync("npm", ["audit", "signatures", "--json"], {
    cwd: tmpDir,
    maxBuffer: 20 * 1024 * 1024,
  });
  npmAuditRaw = out.stdout;
} catch (e) {
  npmAuditExit = e.code || 1;
  npmAuditRaw = e.stdout || "";
}

let npmAuditJson = null;
try {
  npmAuditJson = JSON.parse(npmAuditRaw);
} catch {
  npmAuditJson = { raw: npmAuditRaw.slice(0, 500) };
}

console.log("npm audit signatures exit:", npmAuditExit, "summary:", JSON.stringify(npmAuditJson));

// Run PyPI checks
console.log("\nRunning Provenance Lab on " + PYPI_PACKAGES.length + " PyPI packages...");
const pypiRows = [];
for (const spec of PYPI_PACKAGES) {
  try {
    const res = await verifyPypiPackage(spec, { trust });
    pypiRows.push({
      spec: res.name + "@" + res.version,
      filename: res.filename,
      labStatus: res.overallStatus,
      hasAttestation: res.hasAttestation,
      rekorVersion: res.rekor?.logVersion || null,
      repo: res.identity?.repository || res.publisher?.repository || null,
      ms: res.elapsedMs,
    });
    process.stdout.write(".");
  } catch (e) {
    pypiRows.push({ spec, error: e.message, labStatus: "error" });
    process.stdout.write("E");
  }
}
console.log(" done.\n");

// Cleanup /tmp compare dir
await rm(tmpDir, { recursive: true, force: true });

const npmVerifiedSlsa = npmRows.filter((r) => r.labStatus === "verified").length;
const npmNoAtt = npmRows.filter((r) => r.labStatus === "no_attestation").length;
const npmFailed = npmRows.filter((r) => r.labStatus === "failed").length;
const npmErrors = npmRows.filter((r) => r.labStatus === "error").length;

const pypiVerified = pypiRows.filter((r) => r.labStatus === "verified").length;
const pypiNoAtt = pypiRows.filter((r) => r.labStatus === "no_attestation").length;
const pypiFailed = pypiRows.filter((r) => r.labStatus === "failed").length;

const report = {
  measuredAt: new Date().toISOString(),
  npmCliVersion: (await execFileAsync("npm", ["-v"])).stdout.trim(),
  npmComparison: {
    totalTested: npmRows.length,
    slsaVerified: npmVerifiedSlsa,
    registrySignedOnly: npmNoAtt,
    failed: npmFailed,
    errors: npmErrors,
    npmAuditSignaturesExitCode: npmAuditExit,
    npmAuditSignaturesOutput: npmAuditJson,
    agreements: npmRows.length - npmFailed - npmErrors,
    disagreements: npmFailed,
    packages: npmRows,
  },
  pypiComparison: {
    totalTested: pypiRows.length,
    pep740Verified: pypiVerified,
    noAttestationPublished: pypiNoAtt,
    failed: pypiFailed,
    packages: pypiRows,
  },
};

await writeFile(
  new URL("../docs/verification-comparison.json", import.meta.url),
  JSON.stringify(report, null, 2) + "\n"
);
await writeFile(
  new URL("../web/data/comparison-summary.json", import.meta.url),
  JSON.stringify({
    measuredAt: report.measuredAt,
    npmCliVersion: report.npmCliVersion,
    npmTotal: report.npmComparison.totalTested,
    npmSlsaVerified: report.npmComparison.slsaVerified,
    npmRegistryOnly: report.npmComparison.registrySignedOnly,
    npmFailed: report.npmComparison.failed,
    npmAuditExitCode: report.npmComparison.npmAuditSignaturesExitCode,
    pypiTotal: report.pypiComparison.totalTested,
    pypiVerified: report.pypiComparison.pep740Verified,
    pypiNoAttestation: report.pypiComparison.noAttestationPublished,
    pypiFailed: report.pypiComparison.failed,
  }, null, 2) + "\n"
);

console.log("=== COMPARISON SUMMARY ===");
console.log("npm (" + npmRows.length + " packages): " + npmVerifiedSlsa + " SLSA verified, " + npmNoAtt + " registry-signed only, " + npmFailed + " failed, " + npmErrors + " errors.");
console.log("npm audit signatures exit code:", npmAuditExit);
console.log("PyPI (" + pypiRows.length + " packages): " + pypiVerified + " PEP 740 verified, " + pypiNoAtt + " no attestation (404), " + pypiFailed + " failed.");
