// Complete 7-step cryptographic provenance verifier for npm packages.
// Works identically in browsers and Node.js.

import { derEcdsaToP1363 } from "./asn1.js";
import { LookupError, parsePackageSpec, validatePackage } from "./validate-package.js";
import { fetchWithSignal } from "./net.js";
import {
  base64ToBytes,
  bytesEqual,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  extractHexWindow,
  flipOneByte,
  importPublicKeySpki,
  sha512,
  utf8ToBytes,
} from "./crypto-utils.js";
import { verifyDsseSignature } from "./dsse.js";
import { verifyRekorEntry } from "./rekor.js";
import { verifyRfc3161Timestamp } from "./tsa.js";
import { extractDeclaredRepo, compareDeclaredAndVerifiedRepo } from "./repo-match.js";
import { loadTrustRoots } from "./trust-loader.js";
import {
  extractFulcioIdentity,
  getCertFingerprintSha256,
  parseX509Certificate,
  verifyFulcioChain,
} from "./x509.js";

const LARGE_TARBALL_LIMIT_BYTES = 50 * 1024 * 1024; // 50 MB safety cap for browser memory

export function parseNpmSpec(input) {
  return parsePackageSpec("npm", input);
}

function encodeNpmNameForUrl(name) {
  return name.startsWith("@") ? "@" + encodeURIComponent(name.slice(1)).replace(/%2F/gi, "%2F") : encodeURIComponent(name);
}

function expectedNpmPurl(name, version) {
  const encodedName = name.startsWith("@") ? "%40" + name.slice(1) : name;
  return "pkg:npm/" + encodedName + "@" + version;
}

function decodePurl(purl) {
  try {
    return decodeURIComponent(purl || "");
  } catch {
    return purl || "";
  }
}

async function fetchJsonWithErrors(url, label, fetch = globalThis.fetch) {
  let res;
  try {
    res = await fetch(url, { headers: { Accept: "application/json" } });
  } catch (e) {
    if (e?.name === "AbortError") throw e;
    throw new LookupError("network", "Couldn't check npm right now. Check your connection and try again.");
  }
  if (res.status === 404) return { notFound: true, status: 404, data: null };
  if (res.status === 429) throw new LookupError("network", "Couldn't check npm right now: the registry is limiting requests (HTTP 429). Try again in a moment.");
  if (!res.ok) throw new LookupError("network", "Couldn't check npm right now: the registry returned HTTP " + res.status + " while fetching " + label + ".");
  try {
    return { notFound: false, status: res.status, data: await res.json() };
  } catch (e) {
    if (e?.name === "AbortError") throw e;
    throw new LookupError("network", "Couldn't check npm right now: the registry response could not be read.");
  }
}

function extractBundleCerts(vm) {
  // Sigstore bundle v0.3 uses verificationMaterial.certificate.rawBytes
  // Sigstore bundle v0.1/v0.2 uses verificationMaterial.x509CertificateChain.certificates[].rawBytes
  if (vm?.certificate?.rawBytes) {
    return [base64ToBytes(vm.certificate.rawBytes)];
  }
  if (Array.isArray(vm?.x509CertificateChain?.certificates) && vm.x509CertificateChain.certificates.length > 0) {
    return vm.x509CertificateChain.certificates.map((c) => base64ToBytes(c.rawBytes));
  }
  return [];
}

function applyTamperToBundle(bundle, tamperTarget) {
  if (!bundle || !tamperTarget || tamperTarget === "tarball") return bundle;
  const copy = structuredClone(bundle);
  if (tamperTarget === "dssePayload" && copy.dsseEnvelope?.payload) {
    const b = base64ToBytes(copy.dsseEnvelope.payload);
    copy.dsseEnvelope.payload = bytesToBase64(flipOneByte(b, Math.min(20, b.length - 1)));
  } else if (tamperTarget === "dsseSignature" && copy.dsseEnvelope?.signatures?.[0]?.sig) {
    const b = base64ToBytes(copy.dsseEnvelope.signatures[0].sig);
    copy.dsseEnvelope.signatures[0].sig = bytesToBase64(flipOneByte(b, Math.min(10, b.length - 1)));
  } else if (tamperTarget === "certificate") {
    if (copy.verificationMaterial?.certificate?.rawBytes) {
      const b = base64ToBytes(copy.verificationMaterial.certificate.rawBytes);
      copy.verificationMaterial.certificate.rawBytes = bytesToBase64(flipOneByte(b, b.length - 10));
    } else if (copy.verificationMaterial?.x509CertificateChain?.certificates?.[0]?.rawBytes) {
      const b = base64ToBytes(copy.verificationMaterial.x509CertificateChain.certificates[0].rawBytes);
      copy.verificationMaterial.x509CertificateChain.certificates[0].rawBytes = bytesToBase64(flipOneByte(b, b.length - 10));
    }
  } else if (tamperTarget === "merkleHash" && copy.verificationMaterial?.tlogEntries?.[0]?.inclusionProof?.hashes?.[0]) {
    const b = base64ToBytes(copy.verificationMaterial.tlogEntries[0].inclusionProof.hashes[0]);
    copy.verificationMaterial.tlogEntries[0].inclusionProof.hashes[0] = bytesToBase64(flipOneByte(b, 0));
  } else if (tamperTarget === "checkpoint" && copy.verificationMaterial?.tlogEntries?.[0]?.inclusionProof?.checkpoint?.envelope) {
    const env = copy.verificationMaterial.tlogEntries[0].inclusionProof.checkpoint.envelope;
    const idx = env.lastIndexOf("—");
    if (idx !== -1 && env.length > idx + 12) {
      const ch = env[env.length - 4] === "A" ? "B" : "A";
      copy.verificationMaterial.tlogEntries[0].inclusionProof.checkpoint.envelope =
        env.slice(0, env.length - 4) + ch + env.slice(env.length - 3);
    }
  } else if (tamperTarget === "subject" && copy.dsseEnvelope?.payload) {
    const obj = JSON.parse(bytesToUtf8(base64ToBytes(copy.dsseEnvelope.payload)));
    if (obj.subject?.[0]?.digest?.sha512) {
      const h = obj.subject[0].digest.sha512;
      obj.subject[0].digest.sha512 = (h[0] === "0" ? "1" : "0") + h.slice(1);
      copy.dsseEnvelope.payload = bytesToBase64(utf8ToBytes(JSON.stringify(obj)));
    }
  }
  return copy;
}

export async function verifyNpmPackage(specOrOpts, extraOpts = {}) {
  const opts = typeof specOrOpts === "string"
    ? { ...parseNpmSpec(specOrOpts), ...extraOpts }
    : { ...specOrOpts, ...extraOpts };

  const { name, version = "latest", tamper = null, skipTarball = false, preloaded = null } = opts;
  validatePackage("npm", name, version);
  const fetch = opts.signal ? fetchWithSignal(opts.signal) : globalThis.fetch.bind(globalThis);
  const trust = opts.trust || (await loadTrustRoots());
  const startedAt = Date.now();

  // 1. Fetch package version metadata
  let meta = preloaded?.meta || null;
  if (!meta) {
    const metaUrl = "https://registry.npmjs.org/" + encodeNpmNameForUrl(name) + "/" + encodeURIComponent(version);
    const metaRes = await fetchJsonWithErrors(metaUrl, "npm package metadata", fetch);
    if (metaRes.notFound) {
      throw new LookupError("not_found", "Could not find '" + name + "@" + version + "' on npm. Check the spelling, or note that private scoped packages cannot be read without registry auth.");
    }
    meta = metaRes.data;
  }

  const resolvedName = meta.name || name;
  const resolvedVersion = meta.version || version;
  const dist = meta.dist || {};
  const steps = [];

  // STEP 1: Tarball SHA-512 vs dist.integrity
  let tarballBytes = preloaded?.tarballBytes || null;
  let computedSha512Bytes = null;
  let computedSha512Hex = null;
  let computedIntegrity = null;
  let tarballTampered = false;

  if (skipTarball && !tarballBytes) {
    steps.push({
      id: "tarball_integrity",
      number: 1,
      title: "Tarball SHA-512 matches dist.integrity",
      status: "not_checked",
      summary: "Tarball download skipped in quick scan mode.",
      details: { expectedIntegrity: dist.integrity || null, tarballUrl: dist.tarball || null },
    });
  } else if (!dist.tarball || !dist.integrity) {
    steps.push({
      id: "tarball_integrity",
      number: 1,
      title: "Tarball SHA-512 matches dist.integrity",
      status: "not_checked",
      summary: "Registry metadata is missing dist.tarball or dist.integrity.",
      details: { expectedIntegrity: dist.integrity || null, tarballUrl: dist.tarball || null },
    });
  } else {
    try {
      if (!tarballBytes) {
        const tRes = await fetch(dist.tarball);
        if (!tRes.ok) throw new Error("HTTP " + tRes.status + " downloading tarball");
        const cl = Number(tRes.headers.get("content-length") || "0");
        if (cl > LARGE_TARBALL_LIMIT_BYTES) {
          steps.push({
            id: "tarball_integrity",
            number: 1,
            title: "Tarball SHA-512 matches dist.integrity",
            status: "not_checked",
            summary: "Tarball is larger than 50 MB (" + (cl / (1024 * 1024)).toFixed(1) + " MB); skipped in browser.",
            details: { tarballUrl: dist.tarball, contentLength: cl },
          });
        } else {
          tarballBytes = new Uint8Array(await tRes.arrayBuffer());
        }
      }

      if (tarballBytes) {
        let bytesToHash = tarballBytes;
        let tamperOffset = null;
        let tamperHexBefore = null;
        let tamperHexAfter = null;
        if (tamper === "tarball") {
          tamperOffset = Math.floor(tarballBytes.length / 2);
          tamperHexBefore = extractHexWindow(tarballBytes, tamperOffset, 6);
          bytesToHash = flipOneByte(tarballBytes, tamperOffset);
          tamperHexAfter = extractHexWindow(bytesToHash, tamperOffset, 6);
          tarballTampered = true;
        }
        computedSha512Bytes = await sha512(bytesToHash);
        computedSha512Hex = bytesToHex(computedSha512Bytes);
        computedIntegrity = "sha512-" + bytesToBase64(computedSha512Bytes);

        if (!dist.integrity.startsWith("sha512-")) {
          steps.push({
            id: "tarball_integrity",
            number: 1,
            title: "Tarball SHA-512 matches dist.integrity",
            status: "not_checked",
            summary: "Registry dist.integrity uses non-SHA-512 format: " + dist.integrity.slice(0, 20),
            details: { expectedIntegrity: dist.integrity, computedIntegrity, sizeBytes: bytesToHash.length },
          });
        } else {
          const ok = computedIntegrity === dist.integrity;
          steps.push({
            id: "tarball_integrity",
            number: 1,
            title: "Tarball SHA-512 matches dist.integrity",
            status: ok ? "verified" : "failed",
            summary: ok
              ? "Downloaded " + bytesToHash.length.toLocaleString() + " bytes; SHA-512 matches registry integrity."
              : tarballTampered
                ? "Bit flipped at byte " + tamperOffset + ": SHA-512 digest no longer matches registry integrity."
                : "Downloaded tarball SHA-512 does not match registry dist.integrity.",
            details: {
              tarballUrl: dist.tarball,
              sizeBytes: bytesToHash.length,
              expectedIntegrity: dist.integrity,
              computedIntegrity,
              computedSha512Hex,
              tamperOffset,
              tamperHexBefore,
              tamperHexAfter,
            },
          });
        }
      }
    } catch (e) {
      steps.push({
        id: "tarball_integrity",
        number: 1,
        title: "Tarball SHA-512 matches dist.integrity",
        status: "not_checked",
        summary: "Could not download tarball: " + e.message,
        details: { tarballUrl: dist.tarball, error: e.message },
      });
    }
  }

  // STEP 2: npm Registry ECDSA P-256 signature over name@version:integrity
  const registrySigs = dist.signatures || [];
  if (registrySigs.length === 0) {
    steps.push({
      id: "registry_signature",
      number: 2,
      title: "npm registry ECDSA P-256 signature",
      status: "not_checked",
      summary: "No registry signature present in metadata (common on very old releases).",
      details: { message: resolvedName + "@" + resolvedVersion + ":" + (dist.integrity || "") },
    });
  } else {
    const signedMessage = resolvedName + "@" + resolvedVersion + ":" + dist.integrity;
    const msgBytes = utf8ToBytes(signedMessage);
    let verifiedSig = null;
    const checkedKeys = [];

    for (const sigObj of registrySigs) {
      const keyEntry = (trust.npmKeys.keys || []).find((k) => k.keyid === sigObj.keyid);
      if (!keyEntry) {
        checkedKeys.push({ keyid: sigObj.keyid, status: "unknown_key" });
        continue;
      }
      try {
        const spki = base64ToBytes(keyEntry.key);
        const { key } = await importPublicKeySpki(spki, "ECDSA_P256");
        const derSig = base64ToBytes(sigObj.sig);
        const rawSig = derEcdsaToP1363(derSig, 32);
        const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, rawSig, msgBytes);
        checkedKeys.push({ keyid: sigObj.keyid, expires: keyEntry.expires, status: ok ? "verified" : "failed" });
        if (ok && !verifiedSig) {
          verifiedSig = { keyid: sigObj.keyid, expires: keyEntry.expires };
        }
      } catch (e) {
        checkedKeys.push({ keyid: sigObj.keyid, status: "error", error: e.message });
      }
    }

    steps.push({
      id: "registry_signature",
      number: 2,
      title: "npm registry ECDSA P-256 signature",
      status: verifiedSig ? "verified" : checkedKeys.every((c) => c.status === "unknown_key") ? "not_checked" : "failed",
      summary: verifiedSig
        ? "Verified ECDSA P-256 registry signature using bundled npm key " + verifiedSig.keyid.slice(0, 22) + "… (keys fetched " + trust.npmKeys.fetchedAt.slice(0, 10) + ")."
        : checkedKeys.every((c) => c.status === "unknown_key")
          ? "Registry signature keyid not found in bundled npm keys."
          : "Registry ECDSA P-256 signature failed cryptographic verification.",
      details: {
        signedMessage,
        keysFetchedAt: trust.npmKeys.fetchedAt,
        checkedKeys,
      },
    });
  }

  // Fetch attestations bundle if URL exists
  let attestationsData = preloaded?.attestations || null;
  let attestationsUrl = dist.attestations?.url || null;
  let attestationFetchError = null;

  if (!attestationsData && attestationsUrl) {
    try {
      const aRes = await fetchJsonWithErrors(attestationsUrl, "npm attestations", fetch);
      if (!aRes.notFound) attestationsData = aRes.data;
    } catch (e) {
      attestationFetchError = e.message;
    }
  }

  const allAttestations = attestationsData?.attestations || [];
  const publishAtt = allAttestations.find((a) => a.predicateType?.includes("/npm/attestation/") || a.predicateType?.includes("publish/v0.1"));
  const slsaAtt = allAttestations.find((a) => a.predicateType?.includes("slsa.dev/provenance"));

  // Verify npm publish attestation SEPARATELY from SLSA provenance
  let publishAttestationResult = null;
  if (publishAtt?.bundle) {
    const pBundle = publishAtt.bundle;
    const keyHint = pBundle.verificationMaterial?.publicKey?.hint || null;
    const npmKey = (trust.npmKeys.keys || []).find((k) => k.keyid === keyHint);
    let dsseRes = { ok: false, reason: "Publish attestation keyid not found in bundled npm keys: " + keyHint };
    if (npmKey) {
      dsseRes = await verifyDsseSignature(pBundle.dsseEnvelope, base64ToBytes(npmKey.key), "ECDSA_P256");
    }
    const tlogEntry = pBundle.verificationMaterial?.tlogEntries?.[0] || null;
    const rekorRes = tlogEntry
      ? await verifyRekorEntry(tlogEntry, pBundle.dsseEnvelope, trust.trustedRoot)
      : { ok: false, reason: "No Rekor transparency log entry in publish attestation" };

    let statement = null;
    let subjectOk = null;
    let subjectReason = null;
    try {
      statement = JSON.parse(bytesToUtf8(base64ToBytes(pBundle.dsseEnvelope.payload)));
      const subj = statement.subject?.[0];
      const expectedPurl = expectedNpmPurl(resolvedName, resolvedVersion);
      const nameMatch = decodePurl(subj?.name) === decodePurl(expectedPurl);
      if (computedSha512Hex) {
        const digestMatch = subj?.digest?.sha512?.toLowerCase() === computedSha512Hex.toLowerCase();
        subjectOk = nameMatch && digestMatch;
        if (!nameMatch) subjectReason = "Subject name mismatch: " + subj?.name;
        else if (!digestMatch) subjectReason = "Subject SHA-512 does not match downloaded tarball";
      } else {
        subjectOk = null;
        subjectReason = "Tarball not hashed; cannot compare subject SHA-512 to downloaded file";
      }
    } catch (e) {
      subjectOk = false;
      subjectReason = "Invalid statement JSON: " + e.message;
    }

    publishAttestationResult = {
      present: true,
      predicateType: publishAtt.predicateType,
      mediaType: pBundle.mediaType,
      keyHint,
      dsse: dsseRes,
      rekor: rekorRes,
      statement,
      subjectOk,
      subjectReason,
      overallStatus: dsseRes.ok && rekorRes.ok && subjectOk === true
        ? "verified"
        : dsseRes.ok && rekorRes.ok && subjectOk === null
          ? "not_checked"
          : "failed",
    };
  }

  // Now handle SLSA provenance steps 3..7
  let slsaIdentity = null;
  let slsaStatement = null;
  let slsaRekor = null;
  let slsaCertChain = null;
  let slsaLeafCert = null;

  if (attestationFetchError) {
    for (const [num, id, title] of [
      [3, "dsse_signature", "DSSE signature over PAE"],
      [4, "fulcio_chain", "Fulcio certificate chain to Sigstore trusted root"],
      [5, "cert_identity", "Certificate build identity"],
      [6, "rekor_proof", "Rekor inclusion proof & signed checkpoint"],
      [7, "subject_binding", "Statement subject matches downloaded tarball"],
    ]) {
      steps.push({ id, number: num, title, status: "not_checked", summary: "Could not fetch attestations: " + attestationFetchError, details: {} });
    }
  } else if (!slsaAtt?.bundle) {
    const neutralMsg = publishAtt
      ? "Package has an npm publish attestation, but no SLSA build provenance attestation was published."
      : "No SLSA provenance attestation was published for this release.";
    for (const [num, id, title] of [
      [3, "dsse_signature", "DSSE signature over PAE"],
      [4, "fulcio_chain", "Fulcio certificate chain to Sigstore trusted root"],
      [5, "cert_identity", "Certificate build identity"],
      [6, "rekor_proof", "Rekor inclusion proof & signed checkpoint"],
      [7, "subject_binding", "Statement subject matches downloaded tarball"],
    ]) {
      steps.push({ id, number: num, title, status: "neutral", summary: neutralMsg, details: {} });
    }
  } else {
    const bundle = applyTamperToBundle(slsaAtt.bundle, tamper);
    const certBytesList = extractBundleCerts(bundle.verificationMaterial);

    // Parse leaf cert
    let certParseErr = null;
    let extraIntermediates = [];
    if (certBytesList.length > 0) {
      try {
        slsaLeafCert = parseX509Certificate(certBytesList[0]);
        for (let i = 1; i < certBytesList.length; i++) {
          extraIntermediates.push(parseX509Certificate(certBytesList[i]));
        }
      } catch (e) {
        certParseErr = e.message;
      }
    } else {
      certParseErr = "No X.509 certificate in SLSA bundle verificationMaterial";
    }

    // STEP 3: DSSE signature over PAE
    if (certParseErr || !slsaLeafCert) {
      steps.push({
        id: "dsse_signature",
        number: 3,
        title: "DSSE signature over PAE",
        status: "failed",
        summary: "Cannot verify DSSE signature: " + certParseErr,
        details: { mediaType: bundle.mediaType },
      });
    } else {
      const dsseRes = await verifyDsseSignature(bundle.dsseEnvelope, slsaLeafCert.spkiRaw);
      steps.push({
        id: "dsse_signature",
        number: 3,
        title: "DSSE signature over PAE",
        status: dsseRes.ok ? "verified" : "failed",
        summary: dsseRes.ok
          ? "Verified " + dsseRes.algorithm + " signature over " + dsseRes.paeLength + "-byte DSSEv1 PAE using Fulcio leaf certificate public key."
          : dsseRes.reason,
        details: {
          mediaType: bundle.mediaType,
          payloadType: bundle.dsseEnvelope?.payloadType,
          algorithm: dsseRes.algorithm || null,
          paeLength: dsseRes.paeLength || null,
          signatureCount: bundle.dsseEnvelope?.signatures?.length || 0,
        },
      });
    }

    // STEP 6 (computed before step 4 so we have verified integratedTime for leaf cert validity!)
    const tlogEntry = bundle.verificationMaterial?.tlogEntries?.[0] || null;
    slsaRekor = await verifyRekorEntry(tlogEntry, bundle.dsseEnvelope, trust.trustedRoot);

    // Determine signing time from verified Rekor integratedTime or RFC 3161 TSA timestamp (Rekor v2)
    let signingTime = slsaRekor.ok ? slsaRekor.integratedTime : null;
    let timestampSource = signingTime ? "rekor_integrated_time" : null;
    let tsaResult = null;
    const rfcTs = bundle.verificationMaterial?.timestampVerificationData?.rfc3161Timestamps?.[0]?.signedTimestamp;
    const sigB64 = bundle.dsseEnvelope?.signatures?.[0]?.sig;
    if (rfcTs && sigB64) {
      tsaResult = await verifyRfc3161Timestamp(rfcTs, base64ToBytes(sigB64), trust.trustedRoot);
      if (tsaResult.ok && !signingTime) {
        signingTime = tsaResult.genTime;
        timestampSource = "rfc3161_tsa";
      }
    }

    // STEP 4: Fulcio certificate chain to Sigstore TUF trusted root at signing time
    if (certParseErr || !slsaLeafCert) {
      steps.push({
        id: "fulcio_chain",
        number: 4,
        title: "Fulcio certificate chain to Sigstore trusted root",
        status: "failed",
        summary: "Certificate could not be parsed: " + certParseErr,
        details: {},
      });
    } else if (!signingTime) {
      // If Rekor failed, still try chain at leaf.notBefore to report specific chain failure if cert itself is bad
      const fallbackRes = await verifyFulcioChain(slsaLeafCert, extraIntermediates, trust.trustedRoot, slsaLeafCert.notBefore);
      steps.push({
        id: "fulcio_chain",
        number: 4,
        title: "Fulcio certificate chain to Sigstore trusted root",
        status: fallbackRes.ok ? "not_checked" : "failed",
        summary: fallbackRes.ok
          ? "Certificate chain links to Fulcio root, but signing time could not be trusted because Rekor verification did not pass."
          : fallbackRes.reason,
        details: {
          leafNotBefore: slsaLeafCert.notBefore.toISOString(),
          leafNotAfter: slsaLeafCert.notAfter.toISOString(),
          chain: fallbackRes.chain,
        },
      });
    } else {
      slsaCertChain = await verifyFulcioChain(slsaLeafCert, extraIntermediates, trust.trustedRoot, signingTime);
      const fp = await getCertFingerprintSha256(slsaLeafCert);
      steps.push({
        id: "fulcio_chain",
        number: 4,
        title: "Signing certificate links to Sigstore's public root",
        status: slsaCertChain.ok ? "verified" : slsaCertChain.unknownRoot ? "not_checked" : "failed",
        summary: slsaCertChain.ok
          ? "Verified " + slsaCertChain.chain.length + "-cert chain to " + slsaCertChain.caUri + " (short-lived " + Math.round(slsaCertChain.leafValiditySeconds / 60) + "-min leaf valid at " + signingTime.toISOString() + ")."
          : slsaCertChain.reason,
        details: {
          fingerprintSha256: fp,
          signingTime: signingTime.toISOString(),
          timestampSource,
          tsaResult,
          leafNotBefore: slsaLeafCert.notBefore.toISOString(),
          leafNotAfter: slsaLeafCert.notAfter.toISOString(),
          chain: slsaCertChain.chain,
          tufSha256: trust.sigstore.tufSha256,
          tufFetchedAt: trust.sigstore.fetchedAt,
        },
      });
    }

    // STEP 5: Certificate identity (workflow, issuer, repository, commit)
    if (slsaLeafCert) {
      slsaIdentity = extractFulcioIdentity(slsaLeafCert);
      const hasCoreId = Boolean(slsaIdentity.issuer && (slsaIdentity.repository || slsaIdentity.workflowRef));
      steps.push({
        id: "cert_identity",
        number: 5,
        title: "Certificate build identity",
        status: hasCoreId ? "verified" : "not_checked",
        summary: hasCoreId
          ? "Built from " + (slsaIdentity.repository || slsaIdentity.workflowRef) + (slsaIdentity.commit ? " @ " + slsaIdentity.commit.slice(0, 10) : "") + " via " + slsaIdentity.issuer + "."
          : "Certificate did not contain expected Fulcio OIDC issuer and repository extensions.",
        details: slsaIdentity,
      });
    } else {
      steps.push({
        id: "cert_identity",
        number: 5,
        title: "Certificate build identity",
        status: "failed",
        summary: "No valid certificate to extract build identity from.",
        details: {},
      });
    }

    // STEP 6: Rekor inclusion proof & signed checkpoint
    steps.push({
      id: "rekor_proof",
      number: 6,
      title: "Recorded in the public transparency log",
      status: slsaRekor.ok ? "verified" : slsaRekor.unknownKey ? "not_checked" : "failed",
      summary: slsaRekor.ok
        ? "Verified " + slsaRekor.logVersion + " shard leaf #" + slsaRekor.shardLeafIndex.toLocaleString() + " of " + slsaRekor.treeSize.toLocaleString() + " (" + (slsaRekor.merkle.steps.length - 1) + "-step Merkle path + signed checkpoint)."
        : slsaRekor.reason,
      details: slsaRekor,
    });

    // STEP 7: Statement subject name & SHA-512 equal downloaded file
    try {
      slsaStatement = JSON.parse(bytesToUtf8(base64ToBytes(bundle.dsseEnvelope.payload)));
      const subj = slsaStatement.subject?.[0];
      const expectedPurl = expectedNpmPurl(resolvedName, resolvedVersion);
      const nameMatch = decodePurl(subj?.name) === decodePurl(expectedPurl);
      const stmtSha512 = subj?.digest?.sha512?.toLowerCase() || null;

      if (!computedSha512Hex) {
        steps.push({
          id: "subject_binding",
          number: 7,
          title: "Statement subject matches downloaded tarball",
          status: "not_checked",
          summary: "Tarball bytes were not hashed, so statement SHA-512 could not be compared to the downloaded file.",
          details: { subjectName: subj?.name, expectedPurl, statementSha512: stmtSha512 },
        });
      } else {
        const digestMatch = stmtSha512 === computedSha512Hex.toLowerCase();
        const ok = nameMatch && digestMatch;
        steps.push({
          id: "subject_binding",
          number: 7,
          title: "Statement subject matches downloaded tarball",
          status: ok ? "verified" : "failed",
          summary: ok
            ? "Statement subject " + subj.name + " and SHA-512 match the downloaded tarball byte for byte."
            : !nameMatch
              ? "Statement subject name (" + subj?.name + ") does not match " + expectedPurl
              : "Statement subject SHA-512 does not match the downloaded tarball's SHA-512.",
          details: {
            subjectName: subj?.name || null,
            expectedPurl,
            nameMatch,
            statementSha512: stmtSha512,
            downloadedSha512: computedSha512Hex,
            digestMatch,
            predicateType: slsaStatement.predicateType || null,
          },
        });
      }
    } catch (e) {
      steps.push({
        id: "subject_binding",
        number: 7,
        title: "Statement subject matches downloaded tarball",
        status: "failed",
        summary: "Could not parse DSSE payload as JSON in-toto statement: " + e.message,
        details: {},
      });
    }
  }

  // Compute overall status (strictly origin-focused, never "safe"/"unsafe")
  const hasFailure = steps.some((s) => s.status === "failed");
  const hasSlsa = Boolean(slsaAtt?.bundle);
  const allSlsaVerified = hasSlsa && steps.every((s) => s.status === "verified");
  const anyNotChecked = steps.some((s) => s.status === "not_checked");

  let overallStatus;
  let overallLabel;
  if (hasFailure) {
    overallStatus = "failed";
    overallLabel = tamper ? "Verification broken (tamper test)" : "Verification failed";
  } else if (allSlsaVerified) {
    overallStatus = "verified";
    overallLabel = "SLSA provenance verified";
  } else if (!hasSlsa && steps[0]?.status === "verified" && steps[1]?.status === "verified") {
    overallStatus = "no_attestation";
    overallLabel = publishAtt ? "Registry signed + publish attestation (no SLSA)" : "Registry signed (no SLSA provenance published)";
  } else if (anyNotChecked) {
    overallStatus = "partial";
    overallLabel = "Partially checked";
  } else {
    overallStatus = "no_attestation";
    overallLabel = "No SLSA provenance published";
  }

  const declaredRepo = extractDeclaredRepo("npm", meta);
  const repoComparison = compareDeclaredAndVerifiedRepo(declaredRepo, slsaIdentity?.repository || null, slsaIdentity?.issuer || "");

  return {
    ecosystem: "npm",
    repoComparison,
    name: resolvedName,
    version: resolvedVersion,
    tamper: tamper || null,
    overallStatus,
    overallLabel,
    elapsedMs: Date.now() - startedAt,
    registryUrl: "https://www.npmjs.com/package/" + resolvedName + "/v/" + resolvedVersion,
    tarballUrl: dist.tarball || null,
    attestationsUrl,
    hasSlsaProvenance: hasSlsa,
    hasPublishAttestation: Boolean(publishAtt),
    attestationCount: allAttestations.length,
    predicateTypes: allAttestations.map((a) => a.predicateType),
    publishAttestation: publishAttestationResult,
    identity: slsaIdentity,
    statement: slsaStatement,
    rekor: slsaRekor,
    certChain: slsaCertChain,
    steps,
    // Keep raw artifacts in memory so "Change one byte" can re-verify instantly without re-fetching!
    _cached: {
      meta,
      tarballBytes,
      attestations: attestationsData,
    },
  };
}
