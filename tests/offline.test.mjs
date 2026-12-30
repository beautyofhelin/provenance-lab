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
import { analyzeHistory, getReleaseLine } from "../web/core/history.js";
import { verifyRfc3161Timestamp, verifyTsaChain } from "../web/core/tsa.js";
import { extractDeclaredRepo, compareDeclaredAndVerifiedRepo } from "../web/core/repo-match.js";
import { politeFetch, parseRetryAfterMs } from "../web/core/net.js";
import { parseDer } from "../web/core/asn1.js";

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


await test("history regression: chronological direction & parallel release lines (no false backport alerts)", async () => {
  const rows = [
    { version: "19.0.6", publishedAt: "2026-05-06T00:00:00Z", hasProvenance: false, verified: null, repo: null, workflow: null },
    { version: "19.2.6", publishedAt: "2026-05-06T01:00:00Z", hasProvenance: false, verified: null, repo: null, workflow: null },
    { version: "19.0.7", publishedAt: "2026-06-01T00:00:00Z", hasProvenance: true, verified: true, repo: "facebook/react", workflow: "facebook/react/.github/workflows/rel.yml@main" },
    { version: "19.2.7", publishedAt: "2026-06-01T01:00:00Z", hasProvenance: true, verified: true, repo: "facebook/react", workflow: "facebook/react/.github/workflows/rel.yml@main" },
    { version: "19.2.8", publishedAt: "2026-07-21T00:00:00Z", hasProvenance: true, verified: true, repo: "react/react", workflow: "react/react/.github/workflows/rel.yml@main" },
    // Parallel backport 19.0.8 shipped AFTER 19.2.8 still on react/react; then 19.0.9 backport shipped after 19.3.0
    { version: "19.0.8", publishedAt: "2026-07-21T01:00:00Z", hasProvenance: true, verified: true, repo: "react/react", workflow: "react/react/.github/workflows/rel.yml@main" },
    { version: "19.3.0", publishedAt: "2026-09-09T00:00:00Z", hasProvenance: true, verified: true, repo: "react/react", workflow: "react/react/.github/workflows/rel.yml@main" },
    { version: "19.0.9", publishedAt: "2026-10-14T00:00:00Z", hasProvenance: true, verified: true, repo: "react/react", workflow: "react/react/.github/workflows/rel.yml@main" },
  ];
  const res = analyzeHistory("npm", "react", 8, rows);
  assert.equal(getReleaseLine("19.0.9"), "19.0.x");
  assert.equal(res.notices.some((n) => n.text.includes("facebook/react → react/react")), true, "Direction must be oldest -> newest");
  assert.equal(res.notices.some((n) => n.text.includes("react/react → facebook/react")), false, "Must never be reversed");
  const r1907 = res.rows.find((r) => r.version === "19.0.7");
  const r1928 = res.rows.find((r) => r.version === "19.2.8");
  const r1909 = res.rows.find((r) => r.version === "19.0.9");
  assert.equal(r1907.changeNote, "Provenance added");
  assert.equal(r1928.changeNote, "Repo changed: facebook/react → react/react");
  assert.equal(r1909.changeNote, null, "Normal backport within 19.0.x must not trigger changeNote");

  // Also test Provenance stopped
  const dropped = analyzeHistory("npm", "demo", 2, [
    { version: "1.0.0", publishedAt: "2026-01-01T00:00:00Z", hasProvenance: true, verified: true, repo: "org/demo", workflow: "w.yml" },
    { version: "1.0.1", publishedAt: "2026-02-01T00:00:00Z", hasProvenance: false, verified: null, repo: null, workflow: null },
  ]);
  assert.equal(dropped.rows[0].changeNote, "Provenance stopped (earlier release had it)");
  assert.equal(dropped.notices.some((n) => n.kind === "dropped"), true);
});

await test("rekor regression: shardLeafIndex < treeSize and globalLogIndex kept separate", async () => {
  const f = reactFix;
  const slsa = f.attestations.attestations.find((a) => a.predicateType?.includes("slsa.dev/provenance"));
  const tlog = slsa.bundle.verificationMaterial.tlogEntries[0];
  const r = await verifyRekorEntry(tlog, slsa.bundle.dsseEnvelope, trust.trustedRoot);
  assert.equal(r.ok, true);
  assert.equal(r.shardLeafIndex < r.treeSize, true, "shardLeafIndex must always be less than shard treeSize");
  assert.equal(typeof r.globalLogIndex, "number");
});

await test("RFC 3161 TSA verification: valid Rekor v2 token passes, 1-bit tamper fails", async () => {
  const f = rekor2Fix;
  const bundle = f.bundle;
  const sigBytes = base64ToBytes(bundle.dsseEnvelope.signatures[0].sig);
  const tsB64 = bundle.verificationMaterial.timestampVerificationData.rfc3161Timestamps[0].signedTimestamp;
  const okRes = await verifyRfc3161Timestamp(tsB64, sigBytes, f.trustedRoot);
  assert.equal(okRes.ok, true, "Valid RFC 3161 token should verify: " + okRes.reason);
  assert.equal(okRes.genTime instanceof Date, true);

  // Leaf cert must verify at TSA genTime
  const leaf = parseX509Certificate(base64ToBytes(bundle.verificationMaterial.certificate.rawBytes));
  const chain = await verifyFulcioChain(leaf, [], f.trustedRoot, okRes.genTime);
  assert.equal(chain.ok, true, "Fulcio chain must verify at TSA genTime");

  // Flip 1 bit in DSSE signature -> messageImprint must fail
  const badSig = flipOneByte(sigBytes, 5);
  const badImprint = await verifyRfc3161Timestamp(tsB64, badSig, f.trustedRoot);
  assert.equal(badImprint.ok, false);

  // Flip 1 bit in TSA token -> CMS signature or DER must fail
  const badToken = bytesToBase64(flipOneByte(base64ToBytes(tsB64), 40));
  const badTokenRes = await verifyRfc3161Timestamp(badToken, sigBytes, f.trustedRoot);
  assert.equal(badTokenRes.ok, false);
});

await test("declared vs verified repo comparison: match, rename/separate release repo, undeclared", async () => {
  const d1 = extractDeclaredRepo("npm", { repository: { url: "git+https://github.com/facebook/react.git" } });
  const c1 = compareDeclaredAndVerifiedRepo(d1, "facebook/react", "https://token.actions.githubusercontent.com");
  assert.equal(c1.status, "match");

  const c2 = compareDeclaredAndVerifiedRepo(d1, "react/react", "https://token.actions.githubusercontent.com");
  assert.equal(c2.status, "different");
  assert.equal(c2.note.includes("normal"), true);

  const d3 = extractDeclaredRepo("pypi", { project_urls: {} });
  const c3 = compareDeclaredAndVerifiedRepo(d3, "sigstore/sigstore-python", "https://token.actions.githubusercontent.com");
  assert.equal(c3.status, "undeclared");
});

await test("politeFetch: retries HTTP 429 with Retry-After and succeeds", async () => {
  assert.equal(parseRetryAfterMs("2"), 2000);
  let calls = 0;
  const delays = [];
  const fakeFetch = async () => {
    calls++;
    if (calls === 1) return { status: 429, ok: false, headers: { get: () => "0" } };
    if (calls === 2) return { status: 429, ok: false, headers: { get: () => null } };
    return { status: 200, ok: true, headers: { get: () => null } };
  };
  const res = await politeFetch("https://example.invalid/pkg", {}, {
    maxRetries: 3,
    baseDelayMs: 10,
    fetchImpl: fakeFetch,
    sleepImpl: async (ms) => { delays.push(ms); },
  });
  assert.equal(res.status, 200);
  assert.equal(calls, 3);
  assert.equal(delays.length, 2);
});

await test("fuzzing: DER/ASN.1, X.509, and RFC 3161 TSA parsers survive 200 malformed inputs cleanly", async () => {
  let seed = 1337;
  const next = () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed; };
  const corpus = [
    new Uint8Array([]),
    new Uint8Array([0x30]),
    new Uint8Array([0x30, 0x80]),
    new Uint8Array([0x30, 0x85, 0xff, 0xff, 0xff, 0xff, 0xff]),
    new Uint8Array([0x1f, 0x81, 0x81, 0x81]),
    new Uint8Array([0x30, 0x05, 0x02, 0x01]),
  ];
  for (let i = 0; i < 194; i++) {
    const len = (next() % 64) + 1;
    const buf = new Uint8Array(len);
    for (let j = 0; j < len; j++) buf[j] = next() & 0xff;
    corpus.push(buf);
  }
  for (const buf of corpus) {
    try { parseDer(buf); } catch (e) { assert.equal(e instanceof Error, true); }
    try { parseX509Certificate(buf); } catch (e) { assert.equal(e instanceof Error, true); }
    const r = await verifyRfc3161Timestamp(bytesToBase64(buf), new Uint8Array([1, 2, 3]), trust.trustedRoot);
    assert.equal(r.ok, false);
  }
});

await test("fuzzing: Rekor JSON and lockfile parsers survive malformed, XSS, and __proto__ inputs", async () => {
  const badRekor = [null, {}, { logId: {} }, { logId: { keyId: "bad" }, canonicalizedBody: "not-json!!!" }];
  for (const entry of badRekor) {
    const r = await verifyRekorEntry(entry, { payload: "", signatures: [] }, trust.trustedRoot);
    assert.equal(r.ok, false);
  }
  const badLocks = [
    "",
    "{not json",
    '{"__proto__":{"polluted":true},"packages":{"node_modules/<img src=x onerror=alert(1)>":{"version":"1.0.0"}}}',
    "[]",
    "===\n# comment\n<script>alert(1)</script>==1.0.0\n",
  ];
  for (const txt of badLocks) {
    try {
      parseDependencyFile("package-lock.json", txt);
    } catch (e) {
      assert.equal(e instanceof Error, true);
    }
    try {
      parseDependencyFile("requirements.txt", txt);
    } catch (e) {
      assert.equal(e instanceof Error, true);
    }
  }
  assert.equal(({}).polluted, undefined, "Prototype must never be polluted");
});


await test("RFC 3161 regression: intoto-tsa-timestamp-outside-cert-validity_fail rejected for timestamp outside cert validity", async () => {
  const f = JSON.parse(fs.readFileSync(new URL("./fixtures/intoto-tsa-outside-validity.json", import.meta.url), "utf8"));
  const b = f.bundle;
  const sigBytes = base64ToBytes(b.dsseEnvelope.signatures[0].sig);
  const tsB64 = b.verificationMaterial.timestampVerificationData.rfc3161Timestamps[0].signedTimestamp;
  const tsa = await verifyRfc3161Timestamp(tsB64, sigBytes, f.trustedRoot);
  assert.equal(tsa.ok, true, "TSA token itself must parse & verify cleanly");
  assert.equal(tsa.genTimeIso, "2023-02-02T00:00:00.000Z");

  const certB64 = b.verificationMaterial.certificate?.rawBytes || b.verificationMaterial.x509CertificateChain?.certificates?.[0]?.rawBytes;
  const leaf = parseX509Certificate(base64ToBytes(certB64));
  const chain = await verifyFulcioChain(leaf, [], f.trustedRoot, tsa.genTime);
  assert.equal(chain.ok, false, "Bundle MUST be rejected at TSA genTime");
  assert.equal(chain.reason.includes("outside leaf certificate validity window"), true, "Must fail for cert validity window, got: " + chain.reason);
});

await test("RFC 3161 regression: untrusted TSA authority rejected (never passed)", async () => {
  const b = rekor2Fix.bundle;
  const sigBytes = base64ToBytes(b.dsseEnvelope.signatures[0].sig);
  const tsB64 = b.verificationMaterial.timestampVerificationData.rfc3161Timestamps[0].signedTimestamp;
  // Empty timestampAuthorities
  const rEmpty = await verifyRfc3161Timestamp(tsB64, sigBytes, { ...rekor2Fix.trustedRoot, timestampAuthorities: [] });
  assert.equal(rEmpty.ok, false);
  // Wrong timestampAuthorities (production trust root does not contain custom conformance test TSA)
  const rWrong = await verifyRfc3161Timestamp(tsB64, sigBytes, trust.trustedRoot);
  assert.equal(rWrong.ok, false);
});

await test("RFC 3161 regression: TSA certificate missing id-kp-timeStamping EKU rejected", async () => {
  // Fulcio leaf cert has Code Signing EKU (1.3.6.1.5.5.7.3.3) but NOT id-kp-timeStamping (1.3.6.1.5.5.7.3.8)
  const fulcioLeaf = parseX509Certificate(base64ToBytes(rekor2Fix.bundle.verificationMaterial.certificate.rawBytes));
  const res = await verifyTsaChain(fulcioLeaf, [], rekor2Fix.trustedRoot, fulcioLeaf.notBefore);
  assert.equal(res.ok, false);
  assert.equal(res.reason.includes("id-kp-timeStamping"), true, "Must reject missing EKU, got: " + res.reason);
});

const { registerLookupTests } = await import("./lookup-ui.mjs");
await registerLookupTests(test);

const passed = results.filter((r) => r.ok).length;
const failed = results.filter((r) => !r.ok).length;
console.log("\nOffline summary: " + passed + "/" + results.length + " passed, " + failed + " failed.\n");
if (failed > 0) process.exit(1);
