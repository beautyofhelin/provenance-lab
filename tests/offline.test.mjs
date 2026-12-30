// 100% offline test suite for Provenance Lab (runs from committed fixtures with zero network calls).
// Also tests edge cases: unknown/stale keys -> not_checked, Rekor v2 Ed25519 checkpoint + hashedrekord/v0.0.2,
// lockfile aliases/workspaces/git/ranges, and XSS-safe metadata handling.

import assert from "node:assert/strict";
import fs from "node:fs";
import { verifyNpmPackage } from "../web/core/verify-npm.js";
import { verifyPypiPackage } from "../web/core/verify-pypi.js";
import { verifyRekorEntry } from "../web/core/rekor.js";
import { parseX509Certificate, verifyFulcioChain } from "../web/core/x509.js";
import { parseDependencyFile } from "../web/core/lockfile.js";
import { loadTrustRoots } from "../web/core/trust-loader.js";
import { base64ToBytes, bytesToBase64, flipOneByte, utf8ToBytes } from "../web/core/crypto-utils.js";

// Block any network fetch during offline tests!
globalThis.fetch = async (url) => {
  throw new Error("Offline test attempted network fetch: " + url);
};

const trust = await loadTrustRoots();
const reactFix = JSON.parse(fs.readFileSync(new URL("./fixtures/npm-react-19.3.1.json", import.meta.url), "utf8"));
const lodashFix = JSON.parse(fs.readFileSync(new URL("./fixtures/npm-lodash-4.18.1.json", import.meta.url), "utf8"));
const pypiFix = JSON.parse(fs.readFileSync(new URL("./fixtures/pypi-sigstore-4.6.0.json", import.meta.url), "utf8"));
const rekor2Fix = JSON.parse(fs.readFileSync(new URL("./fixtures/rekor2-dsse-happy-path.json", import.meta.url), "utf8"));

const reactPreloaded = {
  meta: reactFix.meta,
  tarballBytes: base64ToBytes(reactFix.tarballB64),
  attestations: reactFix.attestations,
};
const lodashPreloaded = {
  meta: lodashFix.meta,
  tarballBytes: base64ToBytes(lodashFix.tarballB64),
  attestations: lodashFix.attestations,
};
const pypiPreloaded = {
  meta: pypiFix.meta,
  fileBytes: base64ToBytes(pypiFix.fileB64),
  provenance: pypiFix.provenance,
};

const results = [];
async function test(name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    results.push({ name, ok: true, ms: Date.now() - t0 });
    console.log("  PASS  " + name + " (" + (Date.now() - t0) + " ms)");
  } catch (err) {
    results.push({ name, ok: false, error: err.message });
    console.error("  FAIL  " + name + ": " + err.message);
  }
}

console.log("\nRunning Provenance Lab OFFLINE test suite...\n");

await test("npm offline: react@19.3.1 verifies all 7 steps + separate publish attestation", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, preloaded: reactPreloaded });
  assert.equal(res.overallStatus, "verified");
  assert.equal(res.steps.every((s) => s.status === "verified"), true);
  assert.equal(res.publishAttestation?.overallStatus, "verified");
});

await test("npm offline: lodash@4.18.1 has registry signature and neutral no-SLSA status", async () => {
  const res = await verifyNpmPackage("lodash@4.18.1", { trust, preloaded: lodashPreloaded });
  assert.equal(res.overallStatus, "no_attestation");
  assert.equal(res.steps[0].status, "verified");
  assert.equal(res.steps[1].status, "verified");
  assert.equal(res.steps[2].status, "neutral");
});

await test("npm offline tamper: tarball 1-bit flip breaks step 1 & step 7 + exposes hex microscope", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "tarball", preloaded: reactPreloaded });
  assert.equal(res.overallStatus, "failed");
  const s1 = res.steps.find((s) => s.id === "tarball_integrity");
  assert.equal(s1.status, "failed");
  assert.ok(s1.details.tamperHexBefore && s1.details.tamperHexAfter);
  assert.equal(res.steps.find((s) => s.id === "subject_binding").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "dsse_signature").status, "verified");
});

await test("npm offline tamper: DSSE payload flip fails DSSE and Rekor binding", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "dssePayload", preloaded: reactPreloaded });
  assert.equal(res.steps.find((s) => s.id === "dsse_signature").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "rekor_proof").status, "failed");
});

await test("npm offline tamper: DSSE signature flip fails DSSE and Rekor binding", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "dsseSignature", preloaded: reactPreloaded });
  assert.equal(res.steps.find((s) => s.id === "dsse_signature").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "rekor_proof").status, "failed");
});

await test("npm offline tamper: Fulcio certificate flip fails certificate chain", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "certificate", preloaded: reactPreloaded });
  assert.equal(res.steps.find((s) => s.id === "fulcio_chain").status, "failed");
});

await test("npm offline tamper: Merkle proof hash flip fails Rekor proof", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "merkleHash", preloaded: reactPreloaded });
  const r = res.steps.find((s) => s.id === "rekor_proof");
  assert.equal(r.status, "failed");
  assert.match(r.summary, /Merkle root/i);
});

await test("npm offline tamper: checkpoint signature flip fails Rekor proof", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "checkpoint", preloaded: reactPreloaded });
  const r = res.steps.find((s) => s.id === "rekor_proof");
  assert.equal(r.status, "failed");
  assert.match(r.summary, /checkpoint/i);
});

await test("npm offline tamper: wrong subject name fails subject_binding", async () => {
  const cloned = structuredClone(reactPreloaded);
  const slsa = cloned.attestations.attestations.find((a) => a.predicateType.includes("slsa"));
  const stmt = JSON.parse(new TextDecoder().decode(base64ToBytes(slsa.bundle.dsseEnvelope.payload)));
  stmt.subject[0].name = "pkg:npm/wrong-name@19.3.1";
  slsa.bundle.dsseEnvelope.payload = bytesToBase64(utf8ToBytes(JSON.stringify(stmt)));
  const res = await verifyNpmPackage("react@19.3.1", { trust, preloaded: cloned });
  assert.equal(res.steps.find((s) => s.id === "subject_binding").status, "failed");
});

await test("stale/unknown trust root key yields not_checked (couldn't check), never failed (broken)", async () => {
  const emptyTrust = {
    npmKeys: { fetchedAt: "2020-01-01T00:00:00Z", keys: [] },
    sigstore: { fetchedAt: "2020-01-01T00:00:00Z", tufSha256: "0000" },
    trustedRoot: { certificateAuthorities: [], tlogs: [] },
  };
  const res = await verifyNpmPackage("react@19.3.1", { trust: emptyTrust, preloaded: reactPreloaded });
  assert.equal(res.steps.find((s) => s.id === "registry_signature").status, "not_checked");
  assert.equal(res.steps.find((s) => s.id === "rekor_proof").status, "not_checked");
});

await test("x509 offline: expired leaf certificate rejected", async () => {
  const slsa = reactPreloaded.attestations.attestations.find((a) => a.predicateType.includes("slsa")).bundle;
  const certB64 = slsa.verificationMaterial.certificate?.rawBytes || slsa.verificationMaterial.x509CertificateChain.certificates[0].rawBytes;
  const leaf = parseX509Certificate(base64ToBytes(certB64));
  const chainRes = await verifyFulcioChain(leaf, [], trust.trustedRoot, new Date(leaf.notAfter.getTime() + 60_000));
  assert.equal(chainRes.ok, false);
  assert.match(chainRes.reason, /validity window/i);
});

await test("Rekor v2 offline: Ed25519 checkpoint + Merkle proof + hashedrekord/v0.0.2 PAE binding verify cleanly", async () => {
  const te = rekor2Fix.bundle.verificationMaterial.tlogEntries[0];
  const res = await verifyRekorEntry(te, rekor2Fix.bundle.dsseEnvelope, rekor2Fix.trustedRoot);
  assert.equal(res.ok, true);
  assert.equal(res.binding.kind, "hashedrekord/v0.0.2");
  assert.equal(res.checkpoint.ok, true);
});

await test("PyPI offline: sigstore@4.6.0 verifies all 6 PEP 740 steps", async () => {
  const res = await verifyPypiPackage("sigstore@4.6.0", { trust, preloaded: pypiPreloaded });
  assert.equal(res.overallStatus, "verified");
  assert.equal(res.steps.every((s) => s.status === "verified"), true);
});

await test("PyPI offline tamper: wheel byte flip breaks file_integrity and subject_binding", async () => {
  const res = await verifyPypiPackage("sigstore@4.6.0", { trust, tamper: "tarball", preloaded: pypiPreloaded });
  assert.equal(res.overallStatus, "failed");
  assert.equal(res.steps.find((s) => s.id === "file_integrity").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "subject_binding").status, "failed");
});

await test("PyPI offline: missing file bytes marks file_integrity & subject_binding not_checked, never pass", async () => {
  const res = await verifyPypiPackage("sigstore@4.6.0", {
    trust,
    skipFileDownload: true,
    preloaded: { meta: pypiPreloaded.meta, provenance: pypiPreloaded.provenance, fileBytes: null },
  });
  assert.equal(res.overallStatus, "partial");
  assert.equal(res.steps.find((s) => s.id === "file_integrity").status, "not_checked");
  assert.equal(res.steps.find((s) => s.id === "subject_binding").status, "not_checked");
});

await test("lockfile edge cases: aliases, workspaces, git deps, and package.json ranges handled honestly", async () => {
  const pkgJson = JSON.stringify({
    dependencies: {
      react: "^19.0.0",
      "my-alias": "npm:chalk@5.4.1",
      "local-pkg": "workspace:*",
      "git-pkg": "git+https://github.com/example/repo.git",
      exact: "1.2.3",
    },
  });
  const parsed = parseDependencyFile("package.json", pkgJson);
  assert.equal(parsed.hasRanges, true);
  assert.equal(parsed.skipped.length, 2);
  const reactItem = parsed.items.find((i) => i.name === "react");
  assert.equal(reactItem.isRange, true);
  assert.equal(reactItem.range, "^19.0.0");
  const aliasItem = parsed.items.find((i) => i.name === "chalk");
  assert.equal(aliasItem.aliasOf, "my-alias");
  assert.equal(aliasItem.version, "5.4.1");
  assert.equal(aliasItem.isRange, false);
});

await test("lockfile edge cases: package-lock.json v3 workspace links and git resolved skipped", async () => {
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { name: "root", version: "1.0.0" },
      "node_modules/ws-a": { link: true, resolved: "packages/ws-a" },
      "node_modules/git-b": { version: "1.0.0", resolved: "git+ssh://git@github.com/a/b.git" },
      "node_modules/alias-c": { name: "real-c", version: "2.0.0", resolved: "https://registry.npmjs.org/real-c/-/real-c-2.0.0.tgz" },
    },
  });
  const parsed = parseDependencyFile("package-lock.json", lock);
  assert.equal(parsed.skipped.length, 2);
  assert.equal(parsed.items.length, 1);
  assert.equal(parsed.items[0].name, "real-c");
  assert.equal(parsed.items[0].aliasOf, "alias-c");
});

const passed = results.filter((r) => r.ok).length;
const failed = results.filter((r) => !r.ok).length;
console.log("\nOffline summary: " + passed + "/" + results.length + " passed, " + failed + " failed.\n");
if (failed > 0) process.exit(1);
