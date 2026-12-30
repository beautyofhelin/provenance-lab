// Tests Provenance Lab core against:
// 1. Official sigstore-conformance DSSE & Rekor v2 bundles (/tmp/sigstore-conformance)
// 2. Official sigstore-js verifier (/tmp/official-verifiers) on valid + tampered npm bundles
// 3. Official pypi-attestations verifier (/tmp/pypi-venv) on valid + tampered PyPI bundles

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { verifyDsseSignature } from "../web/core/dsse.js";
import { verifyRekorEntry } from "../web/core/rekor.js";
import { verifyRfc3161Timestamp } from "../web/core/tsa.js";
import { parseX509Certificate, verifyFulcioChain } from "../web/core/x509.js";
import { loadTrustRoots } from "../web/core/trust-loader.js";
import { verifyNpmPackage } from "../web/core/verify-npm.js";
import { verifyPypiPackage } from "../web/core/verify-pypi.js";
import { base64ToBytes, bytesToBase64, flipOneByte, sha256, bytesToHex } from "../web/core/crypto-utils.js";

const CONFORMANCE_DIR = "/tmp/sigstore-conformance/test/assets/bundle-verify";
const defaultTrust = await loadTrustRoots();

// Helper to verify a generic Sigstore DSSE bundle using our core modules
async function verifySigstoreDsseBundle(bundle, trustedRoot, artifactBytes = null) {
  if (!bundle || typeof bundle !== "object") return { ok: false, reason: "Malformed bundle JSON" };
  const vm = bundle.verificationMaterial;
  const dsse = bundle.dsseEnvelope;
  if (!vm || !dsse) return { ok: false, reason: "Not a DSSE bundle" };

  // Extract leaf cert (+ intermediates if present)
  let certBytesList = [];
  if (vm.certificate?.rawBytes) certBytesList = [base64ToBytes(vm.certificate.rawBytes)];
  else if (vm.x509CertificateChain?.certificates?.length) {
    certBytesList = vm.x509CertificateChain.certificates.map((c) => base64ToBytes(c.rawBytes));
  }
  if (certBytesList.length === 0) return { ok: false, reason: "Empty certificate chain" };

  let leaf;
  let intermediates = [];
  try {
    leaf = parseX509Certificate(certBytesList[0]);
    for (let i = 1; i < certBytesList.length; i++) intermediates.push(parseX509Certificate(certBytesList[i]));
  } catch (e) {
    return { ok: false, reason: "Certificate parse error: " + e.message };
  }

  // Reject embedded root CA cert in leaf chain if leaf is CA
  if (leaf.basicConstraints.isCA) return { ok: false, reason: "Leaf is CA" };

  // 1. DSSE signature
  const dsseRes = await verifyDsseSignature(dsse, leaf.spkiRaw);
  if (!dsseRes.ok) return { ok: false, reason: "DSSE: " + dsseRes.reason };

  // 2. Rekor entry
  const tlogEntry = vm.tlogEntries?.[0];
  const rekorRes = await verifyRekorEntry(tlogEntry, dsse, trustedRoot);
  if (!rekorRes.ok) return { ok: false, reason: "Rekor: " + rekorRes.reason };

  // Determine signing time: Rekor v1 integratedTime or verified RFC 3161 TSA timestamp (Rekor v2)
  let signingTime = rekorRes.integratedTime;
  let timestampSource = signingTime ? "rekor_integrated_time" : null;
  if (!signingTime) {
    const rfcTs = vm.timestampVerificationData?.rfc3161Timestamps?.[0]?.signedTimestamp;
    const sigB64 = dsse.signatures?.[0]?.sig;
    if (rfcTs && sigB64) {
      const tsa = await verifyRfc3161Timestamp(rfcTs, base64ToBytes(sigB64), trustedRoot);
      if (!tsa.ok) return { ok: false, reason: "TSA: " + tsa.reason };
      signingTime = tsa.genTime;
      timestampSource = "rfc3161_tsa";
    }
  }
  if (!signingTime) {
    return { ok: false, reason: "Missing verified signing timestamp (neither integratedTime nor RFC 3161 TSA)" };
  }

  // 3. Fulcio chain at signingTime
  const chainRes = await verifyFulcioChain(leaf, intermediates, trustedRoot, signingTime);
  if (!chainRes.ok) return { ok: false, reason: "X509: " + chainRes.reason };

  // 4. Optional artifact digest check
  if (artifactBytes) {
    const stmt = JSON.parse(new TextDecoder().decode(base64ToBytes(dsse.payload)));
    const expectedSha256 = stmt.subject?.[0]?.digest?.sha256?.toLowerCase();
    const actualSha256 = bytesToHex(await sha256(artifactBytes));
    if (expectedSha256 && expectedSha256 !== actualSha256) {
      return { ok: false, reason: "Subject SHA-256 mismatch" };
    }
  }

  return { ok: true, logVersion: rekorRes.logVersion };
}

// 1. Run sigstore-conformance DSSE cases
const caseDirs = fs.readdirSync(CONFORMANCE_DIR).sort();
const conformanceResults = [];
for (const dir of caseDirs) {
  const full = path.join(CONFORMANCE_DIR, dir);
  if (!fs.statSync(full).isDirectory()) continue;
  const bundlePath = path.join(full, "bundle.sigstore.json");
  if (!fs.existsSync(bundlePath)) continue;

  let rawText = fs.readFileSync(bundlePath, "utf8");
  let bundle = null;
  try { bundle = JSON.parse(rawText); } catch { /* malformed json case */ }

  // Only test DSSE bundles + malformed/empty-cert cases relevant to our DSSE verifier
  const isDsse = bundle?.dsseEnvelope != null;
  const isGeneralFail = dir.includes("dsse") || dir.includes("intoto") || dir.includes("rekor2-dsse");
  if (!isDsse && !isGeneralFail) continue;

  const expectPass = !dir.endsWith("_fail");
  const trPath = path.join(full, "trusted_root.json");
  const tr = fs.existsSync(trPath) ? JSON.parse(fs.readFileSync(trPath, "utf8")) : defaultTrust.trustedRoot;
  const artPath = path.join(full, "artifact");
  const artBytes = fs.existsSync(artPath) ? new Uint8Array(fs.readFileSync(artPath)) : null;

  const res = await verifySigstoreDsseBundle(bundle, tr, artBytes);
  const agreed = res.ok === expectPass;
  conformanceResults.push({
    case: dir,
    expected: expectPass ? "pass" : "fail",
    actual: res.ok ? "pass" : "fail",
    agreed,
    unsupported: res.unsupported || null,
    reason: res.reason || null,
  });
}

console.log("=== SIGSTORE-CONFORMANCE (DSSE & REKOR V2 CASES) ===");
for (const r of conformanceResults) {
  console.log((r.agreed ? "  MATCH " : "  DIFF  ") + r.case.padEnd(46) + " exp=" + r.expected + " got=" + r.actual + (r.reason ? " | " + r.reason.slice(0, 80) : ""));
}
const confAgreed = conformanceResults.filter((r) => r.agreed).length;
console.log("Conformance summary: " + confAgreed + "/" + conformanceResults.length + " matched.\n");

// 2. Compare with official sigstore-js on valid + tampered npm bundles
const require = createRequire(import.meta.url);
const sigstoreJs = require("/tmp/official-verifiers/node_modules/sigstore");

const reactRes = await verifyNpmPackage("react@19.3.1", { trust: defaultTrust });
const slsaBundle = reactRes._cached.attestations.attestations.find((a) => a.predicateType.includes("slsa")).bundle;
const tarballBuf = Buffer.from(reactRes._cached.tarballBytes);

const tamperModes = [null, "tarball", "dssePayload", "dsseSignature", "certificate", "merkleHash", "checkpoint", "subject"];
const sigstoreJsComp = [];

for (const mode of tamperModes) {
  const labRes = await verifyNpmPackage("react@19.3.1", { trust: defaultTrust, tamper: mode, preloaded: reactRes._cached });
  const labOk = labRes.overallStatus === "verified";

  // Build same tampered bundle/buffer for official sigstore-js
  const bCopy = structuredClone(slsaBundle);
  let bufCopy = Buffer.from(tarballBuf);
  if (mode === "tarball") bufCopy[Math.floor(bufCopy.length / 2)] ^= 0x01;
  else if (mode === "dssePayload") {
    const b = base64ToBytes(bCopy.dsseEnvelope.payload);
    bCopy.dsseEnvelope.payload = bytesToBase64(flipOneByte(b, 20));
  } else if (mode === "dsseSignature") {
    const b = base64ToBytes(bCopy.dsseEnvelope.signatures[0].sig);
    bCopy.dsseEnvelope.signatures[0].sig = bytesToBase64(flipOneByte(b, 10));
  } else if (mode === "certificate") {
    const raw = bCopy.verificationMaterial.certificate?.rawBytes || bCopy.verificationMaterial.x509CertificateChain.certificates[0].rawBytes;
    const f = bytesToBase64(flipOneByte(base64ToBytes(raw), base64ToBytes(raw).length - 10));
    if (bCopy.verificationMaterial.certificate) bCopy.verificationMaterial.certificate.rawBytes = f;
    else bCopy.verificationMaterial.x509CertificateChain.certificates[0].rawBytes = f;
  } else if (mode === "merkleHash") {
    const b = base64ToBytes(bCopy.verificationMaterial.tlogEntries[0].inclusionProof.hashes[0]);
    bCopy.verificationMaterial.tlogEntries[0].inclusionProof.hashes[0] = bytesToBase64(flipOneByte(b, 0));
  } else if (mode === "checkpoint") {
    const env = bCopy.verificationMaterial.tlogEntries[0].inclusionProof.checkpoint.envelope;
    const ch = env[env.length - 4] === "A" ? "B" : "A";
    bCopy.verificationMaterial.tlogEntries[0].inclusionProof.checkpoint.envelope = env.slice(0, env.length - 4) + ch + env.slice(env.length - 3);
  } else if (mode === "subject") {
    const obj = JSON.parse(Buffer.from(bCopy.dsseEnvelope.payload, "base64").toString("utf8"));
    const h = obj.subject[0].digest.sha512;
    obj.subject[0].digest.sha512 = (h[0] === "0" ? "1" : "0") + h.slice(1);
    bCopy.dsseEnvelope.payload = Buffer.from(JSON.stringify(obj)).toString("base64");
  }

  let officialOk = false;
  let officialErr = null;
  try {
    await sigstoreJs.verify(bCopy, bufCopy, {
      certificateIssuer: "https://token.actions.githubusercontent.com",
    });
    officialOk = true;
  } catch (e) {
    officialOk = false;
    officialErr = e.message;
  }

  sigstoreJsComp.push({
    mode: mode || "valid",
    labOk,
    officialOk,
    agreed: labOk === officialOk,
    officialErr: officialErr ? officialErr.slice(0, 90) : null,
  });
}

console.log("=== HEAD-TO-HEAD VS OFFICIAL SIGSTORE-JS (react@19.3.1 valid + 7 tamper modes) ===");
for (const r of sigstoreJsComp) {
  console.log((r.agreed ? "  MATCH " : "  DIFF  ") + r.mode.padEnd(16) + " lab=" + r.labOk + " sigstore-js=" + r.officialOk + (r.officialErr ? " | " + r.officialErr : ""));
}

// 3. Compare with official pypi-attestations on valid + tampered sigstore@4.6.0
const pypiRes = await verifyPypiPackage("sigstore@4.6.0", { trust: defaultTrust });
fs.mkdirSync("/tmp/pypi-comp-tmp", { recursive: true });
fs.writeFileSync("/tmp/pypi-comp-tmp/prov.json", JSON.stringify(pypiRes._cached.provenance));
fs.writeFileSync("/tmp/pypi-comp-tmp/" + pypiRes.filename, pypiRes._cached.fileBytes);

const pyCheckCode = `
import json, base64, hashlib
from pathlib import Path
from pypi_attestations import Provenance, Distribution, GitHubPublisher

prov_raw = json.loads(Path("/tmp/pypi-comp-tmp/prov.json").read_text())
whl_bytes = Path("/tmp/pypi-comp-tmp/${pypiRes.filename}").read_bytes()
pub = GitHubPublisher(repository="sigstore/sigstore-python", workflow="release.yml")

def flip_b64(s, idx=10):
    b = bytearray(base64.b64decode(s))
    b[min(idx, len(b)-1)] ^= 1
    return base64.b64encode(bytes(b)).decode()

modes = ["valid", "tarball", "dssePayload", "dsseSignature", "certificate", "merkleHash", "checkpoint"]
out = []
for m in modes:
    p = json.loads(json.dumps(prov_raw))
    wb = bytearray(whl_bytes)
    att = p["attestation_bundles"][0]["attestations"][0]
    if m == "tarball":
        wb[len(wb)//2] ^= 1
    elif m == "dssePayload":
        att["envelope"]["statement"] = flip_b64(att["envelope"]["statement"], 20)
    elif m == "dsseSignature":
        att["envelope"]["signature"] = flip_b64(att["envelope"]["signature"], 10)
    elif m == "certificate":
        att["verification_material"]["certificate"] = flip_b64(att["verification_material"]["certificate"], 200)
    elif m == "merkleHash":
        att["verification_material"]["transparency_entries"][0]["inclusionProof"]["hashes"][0] = flip_b64(
            att["verification_material"]["transparency_entries"][0]["inclusionProof"]["hashes"][0], 0
        )
    elif m == "checkpoint":
        env = att["verification_material"]["transparency_entries"][0]["inclusionProof"]["checkpoint"]["envelope"]
        ch = "B" if env[-4] == "A" else "A"
        att["verification_material"]["transparency_entries"][0]["inclusionProof"]["checkpoint"]["envelope"] = env[:-4] + ch + env[-3:]

    dist = Distribution(name="${pypiRes.filename}", digest=hashlib.sha256(bytes(wb)).hexdigest())
    ok = False
    err = None
    try:
        prov_obj = Provenance.model_validate(p)
        prov_obj.attestation_bundles[0].attestations[0].verify(pub, dist)
        ok = True
    except Exception as e:
        ok = False
        err = str(e)[:90]
    out.append({"mode": m, "officialOk": ok, "err": err})
print(json.dumps(out))
`;

const pyOut = JSON.parse(execFileSync("/tmp/pypi-venv/bin/python", ["-c", pyCheckCode], { encoding: "utf8" }));
const pypiComp = [];
for (const row of pyOut) {
  const mode = row.mode === "valid" ? null : row.mode;
  const lab = await verifyPypiPackage("sigstore@4.6.0", { trust: defaultTrust, tamper: mode, preloaded: pypiRes._cached });
  const labOk = lab.overallStatus === "verified";
  pypiComp.push({
    mode: row.mode,
    labOk,
    officialOk: row.officialOk,
    agreed: labOk === row.officialOk,
    officialErr: row.err,
  });
}

console.log("\n=== HEAD-TO-HEAD VS OFFICIAL PYPI-ATTESTATIONS (sigstore@4.6.0 valid + 6 tamper modes) ===");
for (const r of pypiComp) {
  console.log((r.agreed ? "  MATCH " : "  DIFF  ") + r.mode.padEnd(16) + " lab=" + r.labOk + " pypi-att=" + r.officialOk + (r.officialErr ? " | " + r.officialErr : ""));
}

fs.rmSync("/tmp/pypi-comp-tmp", { recursive: true, force: true });

fs.writeFileSync(
  new URL("../docs/conformance-report.json", import.meta.url),
  JSON.stringify({
    measuredAt: new Date().toISOString(),
    sigstoreConformance: {
      total: conformanceResults.length,
      matched: conformanceResults.filter((r) => r.agreed).length,
      mismatches: conformanceResults.filter((r) => !r.agreed),
      cases: conformanceResults,
    },
    sigstoreJs: {
      total: sigstoreJsComp.length,
      matched: sigstoreJsComp.filter((r) => r.agreed).length,
      cases: sigstoreJsComp,
    },
    pypiAttestations: {
      total: pypiComp.length,
      matched: pypiComp.filter((r) => r.agreed).length,
      cases: pypiComp,
    },
  }, null, 2) + "\n"
);
