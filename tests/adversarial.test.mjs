// Adversarial & unit test suite for Provenance Lab verification core.
// Tests every required failure mode on real npm and PyPI bundles, asserting exact failure reasons.

import assert from "node:assert/strict";
import { verifyNpmPackage } from "../web/core/verify-npm.js";
import { verifyPypiPackage } from "../web/core/verify-pypi.js";
import { loadTrustRoots } from "../web/core/trust-loader.js";
import { parseX509Certificate, verifyFulcioChain } from "../web/core/x509.js";
import { verifyRekorEntry } from "../web/core/rekor.js";
import { base64ToBytes, bytesToBase64, flipOneByte, utf8ToBytes } from "../web/core/crypto-utils.js";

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

console.log("\nRunning Provenance Lab adversarial test suite...\n");

const trust = await loadTrustRoots();

// Fetch two real verified npm packages + one real verified PyPI package once to reuse cached bytes
const reactBase = await verifyNpmPackage("react@19.3.1", { trust });
const viteBase = await verifyNpmPackage("vite@8.4.6", { trust });
const pypiBase = await verifyPypiPackage("sigstore@4.6.0", { trust });

await test("npm baseline: react@19.3.1 verifies all 7 steps + publish attestation", async () => {
  assert.equal(reactBase.overallStatus, "verified");
  assert.equal(reactBase.steps.length, 7);
  for (const s of reactBase.steps) assert.equal(s.status, "verified", "step " + s.id);
  assert.equal(reactBase.publishAttestation?.overallStatus, "verified");
});

await test("npm baseline: scoped package @sigstore/verify verifies cleanly", async () => {
  const res = await verifyNpmPackage("@sigstore/verify@latest", { trust });
  assert.equal(res.overallStatus, "verified");
  assert.equal(res.steps.every((s) => s.status === "verified"), true);
});

await test("npm baseline: lodash@4.18.1 has registry signature and neutral no-SLSA status", async () => {
  const res = await verifyNpmPackage("lodash@4.18.1", { trust });
  assert.equal(res.overallStatus, "no_attestation");
  assert.equal(res.steps[0].status, "verified");
  assert.equal(res.steps[1].status, "verified");
  assert.equal(res.steps[2].status, "neutral");
});

await test("npm tamper: changed tarball byte fails step 1 & step 7 with digest mismatch", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "tarball", preloaded: reactBase._cached });
  assert.equal(res.overallStatus, "failed");
  assert.equal(res.steps.find((s) => s.id === "tarball_integrity").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "subject_binding").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "dsse_signature").status, "verified");
  assert.equal(res.steps.find((s) => s.id === "rekor_proof").status, "verified");
});

await test("npm tamper: changed DSSE payload fails DSSE signature and Rekor entry binding", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "dssePayload", preloaded: reactBase._cached });
  assert.equal(res.overallStatus, "failed");
  assert.equal(res.steps.find((s) => s.id === "dsse_signature").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "rekor_proof").status, "failed");
  assert.match(res.steps.find((s) => s.id === "rekor_proof").summary, /payloadHash/i);
});

await test("npm tamper: changed DSSE signature fails DSSE signature and Rekor binding", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "dsseSignature", preloaded: reactBase._cached });
  assert.equal(res.overallStatus, "failed");
  assert.equal(res.steps.find((s) => s.id === "dsse_signature").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "rekor_proof").status, "failed");
});

await test("npm tamper: changed Fulcio certificate fails certificate chain", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "certificate", preloaded: reactBase._cached });
  assert.equal(res.overallStatus, "failed");
  assert.equal(res.steps.find((s) => s.id === "fulcio_chain").status, "failed");
});

await test("npm tamper: changed Merkle inclusion proof hash fails Rekor proof", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "merkleHash", preloaded: reactBase._cached });
  assert.equal(res.overallStatus, "failed");
  const rStep = res.steps.find((s) => s.id === "rekor_proof");
  assert.equal(rStep.status, "failed");
  assert.match(rStep.summary, /Merkle root/i);
});

await test("npm tamper: changed Rekor checkpoint signature fails checkpoint verification", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "checkpoint", preloaded: reactBase._cached });
  assert.equal(res.overallStatus, "failed");
  const rStep = res.steps.find((s) => s.id === "rekor_proof");
  assert.equal(rStep.status, "failed");
  assert.match(rStep.summary, /checkpoint/i);
});

await test("npm tamper: wrong subject digest fails subject_binding", async () => {
  const res = await verifyNpmPackage("react@19.3.1", { trust, tamper: "subject", preloaded: reactBase._cached });
  assert.equal(res.overallStatus, "failed");
  const sStep = res.steps.find((s) => s.id === "subject_binding");
  assert.equal(sStep.status, "failed");
  assert.match(sStep.summary, /SHA-512/i);
});

await test("npm tamper: wrong subject package name fails subject_binding", async () => {
  const cloned = structuredClone(reactBase._cached);
  const slsa = cloned.attestations.attestations.find((a) => a.predicateType.includes("slsa"));
  const stmt = JSON.parse(new TextDecoder().decode(base64ToBytes(slsa.bundle.dsseEnvelope.payload)));
  stmt.subject[0].name = "pkg:npm/other-package@19.3.1";
  slsa.bundle.dsseEnvelope.payload = bytesToBase64(utf8ToBytes(JSON.stringify(stmt)));
  const res = await verifyNpmPackage("react@19.3.1", { trust, preloaded: cloned });
  const sStep = res.steps.find((s) => s.id === "subject_binding");
  assert.equal(sStep.status, "failed");
  assert.match(sStep.summary, /subject name/i);
});

await test("npm tamper: swapped Rekor entry from another package fails Rekor binding", async () => {
  const reactSlsa = reactBase._cached.attestations.attestations.find((a) => a.predicateType.includes("slsa")).bundle;
  const viteSlsa = viteBase._cached.attestations.attestations.find((a) => a.predicateType.includes("slsa")).bundle;
  // Pass vite's valid Rekor entry with react's DSSE envelope
  const rekorRes = await verifyRekorEntry(
    viteSlsa.verificationMaterial.tlogEntries[0],
    reactSlsa.dsseEnvelope,
    trust.trustedRoot
  );
  assert.equal(rekorRes.ok, false);
  assert.match(rekorRes.reason, /does not match DSSE envelope/i);
});

await test("x509 unit: expired leaf certificate (signing time after notAfter) is rejected", async () => {
  const slsa = reactBase._cached.attestations.attestations.find((a) => a.predicateType.includes("slsa")).bundle;
  const certB64 = slsa.verificationMaterial.certificate?.rawBytes || slsa.verificationMaterial.x509CertificateChain.certificates[0].rawBytes;
  const leaf = parseX509Certificate(base64ToBytes(certB64));
  const afterExpiry = new Date(leaf.notAfter.getTime() + 60_000);
  const chainRes = await verifyFulcioChain(leaf, [], trust.trustedRoot, afterExpiry);
  assert.equal(chainRes.ok, false);
  assert.match(chainRes.reason, /outside leaf certificate validity window/i);
});

await test("x509 unit: wrong/empty CA trusted root is rejected", async () => {
  const slsa = reactBase._cached.attestations.attestations.find((a) => a.predicateType.includes("slsa")).bundle;
  const certB64 = slsa.verificationMaterial.certificate?.rawBytes || slsa.verificationMaterial.x509CertificateChain.certificates[0].rawBytes;
  const leaf = parseX509Certificate(base64ToBytes(certB64));
  const badRoot = { certificateAuthorities: [] };
  const chainRes = await verifyFulcioChain(leaf, [], badRoot, leaf.notBefore);
  assert.equal(chainRes.ok, false);
  assert.match(chainRes.reason, /No trusted Fulcio CA chain/i);
});

await test("x509 unit: tampered root CA cert in trusted root fails chain verification", async () => {
  const slsa = reactBase._cached.attestations.attestations.find((a) => a.predicateType.includes("slsa")).bundle;
  const certB64 = slsa.verificationMaterial.certificate?.rawBytes || slsa.verificationMaterial.x509CertificateChain.certificates[0].rawBytes;
  const leaf = parseX509Certificate(base64ToBytes(certB64));
  const tamperedRoot = structuredClone(trust.trustedRoot);
  for (const ca of tamperedRoot.certificateAuthorities) {
    for (const c of ca.certChain.certificates) {
      const b = base64ToBytes(c.rawBytes);
      c.rawBytes = bytesToBase64(flipOneByte(b, b.length - 8));
    }
  }
  const chainRes = await verifyFulcioChain(leaf, [], tamperedRoot, leaf.notBefore);
  assert.equal(chainRes.ok, false);
});

await test("PyPI baseline: sigstore@4.6.0 verifies all 6 steps (PEP 740)", async () => {
  assert.equal(pypiBase.overallStatus, "verified");
  assert.equal(pypiBase.steps.length, 6);
  for (const s of pypiBase.steps) assert.equal(s.status, "verified", "step " + s.id);
});

await test("PyPI baseline: 404 provenance (requests@2.32.3) is neutral, never failed", async () => {
  const res = await verifyPypiPackage("requests@2.32.3", { trust });
  assert.equal(res.overallStatus, "no_attestation");
  assert.equal(res.steps[0].status, "verified");
  assert.equal(res.steps[1].status, "neutral");
});

await test("PyPI tamper: changed wheel byte fails file_integrity and subject_binding", async () => {
  const res = await verifyPypiPackage("sigstore@4.6.0", { trust, tamper: "tarball", preloaded: pypiBase._cached });
  assert.equal(res.overallStatus, "failed");
  assert.equal(res.steps.find((s) => s.id === "file_integrity").status, "failed");
  assert.equal(res.steps.find((s) => s.id === "subject_binding").status, "failed");
});

await test("PyPI tamper: changed checkpoint signature fails Rekor proof", async () => {
  const res = await verifyPypiPackage("sigstore@4.6.0", { trust, tamper: "checkpoint", preloaded: pypiBase._cached });
  assert.equal(res.overallStatus, "failed");
  assert.equal(res.steps.find((s) => s.id === "rekor_proof").status, "failed");
});

await test("PyPI not_checked rule: skipping file download marks step 1 & step 6 not_checked, never pass", async () => {
  const res = await verifyPypiPackage("sigstore@4.6.0", {
    trust,
    skipFileDownload: true,
    preloaded: { meta: pypiBase._cached.meta, provenance: pypiBase._cached.provenance, fileBytes: null },
  });
  assert.equal(res.overallStatus, "partial");
  assert.equal(res.steps.find((s) => s.id === "file_integrity").status, "not_checked");
  assert.equal(res.steps.find((s) => s.id === "subject_binding").status, "not_checked");
  assert.equal(res.steps.find((s) => s.id === "rekor_proof").status, "verified");
});

const passed = results.filter((r) => r.ok).length;
const failed = results.filter((r) => !r.ok).length;
console.log("\nSummary: " + passed + "/" + results.length + " passed, " + failed + " failed.\n");
if (failed > 0) process.exit(1);
