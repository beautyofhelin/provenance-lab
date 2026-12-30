import { LookupError, parsePackageSpec, validatePackage } from "./validate-package.js";
import { fetchWithSignal } from "./net.js";
// Complete cryptographic provenance verifier for PyPI packages (PEP 740).
// Works in both browser and Node.js CLI.

import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  extractHexWindow,
  flipOneByte,
  sha256,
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

const LARGE_WHEEL_LIMIT_BYTES = 50 * 1024 * 1024;
const PYPI_DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json";

export function parsePypiSpec(input) {
  return parsePackageSpec("pypi", input);
}

function applyTamperToPypiAttestation(att, tamperTarget) {
  if (!att || !tamperTarget || tamperTarget === "tarball") return att;
  const copy = structuredClone(att);
  if (tamperTarget === "dssePayload" && copy.envelope?.statement) {
    const b = base64ToBytes(copy.envelope.statement);
    copy.envelope.statement = bytesToBase64(flipOneByte(b, Math.min(20, b.length - 1)));
  } else if (tamperTarget === "dsseSignature" && copy.envelope?.signature) {
    const b = base64ToBytes(copy.envelope.signature);
    copy.envelope.signature = bytesToBase64(flipOneByte(b, Math.min(10, b.length - 1)));
  } else if (tamperTarget === "certificate" && copy.verification_material?.certificate) {
    const b = base64ToBytes(copy.verification_material.certificate);
    copy.verification_material.certificate = bytesToBase64(flipOneByte(b, b.length - 10));
  } else if (tamperTarget === "merkleHash" && copy.verification_material?.transparency_entries?.[0]?.inclusionProof?.hashes?.[0]) {
    const b = base64ToBytes(copy.verification_material.transparency_entries[0].inclusionProof.hashes[0]);
    copy.verification_material.transparency_entries[0].inclusionProof.hashes[0] = bytesToBase64(flipOneByte(b, 0));
  } else if (tamperTarget === "checkpoint" && copy.verification_material?.transparency_entries?.[0]?.inclusionProof?.checkpoint?.envelope) {
    const env = copy.verification_material.transparency_entries[0].inclusionProof.checkpoint.envelope;
    const idx = env.lastIndexOf("—");
    if (idx !== -1 && env.length > idx + 12) {
      const ch = env[env.length - 4] === "A" ? "B" : "A";
      copy.verification_material.transparency_entries[0].inclusionProof.checkpoint.envelope =
        env.slice(0, env.length - 4) + ch + env.slice(env.length - 3);
    }
  } else if (tamperTarget === "subject" && copy.envelope?.statement) {
    const obj = JSON.parse(bytesToUtf8(base64ToBytes(copy.envelope.statement)));
    if (obj.subject?.[0]?.digest?.sha256) {
      const h = obj.subject[0].digest.sha256;
      obj.subject[0].digest.sha256 = (h[0] === "0" ? "1" : "0") + h.slice(1);
      copy.envelope.statement = bytesToBase64(utf8ToBytes(JSON.stringify(obj)));
    }
  }
  return copy;
}

export async function verifyPypiPackage(specOrOpts, extraOpts = {}) {
  const opts = typeof specOrOpts === "string"
    ? { ...parsePypiSpec(specOrOpts), ...extraOpts }
    : { ...specOrOpts, ...extraOpts };

  const {
    name,
    version = "latest",
    filename = null,
    localFileBytes = null,
    tamper = null,
    skipFileDownload = false,
    preloaded = null,
  } = opts;

  validatePackage("pypi", name, version);
  const fetch = opts.signal ? fetchWithSignal(opts.signal) : globalThis.fetch.bind(globalThis);
  const trust = opts.trust || (await loadTrustRoots());
  const startedAt = Date.now();

  // 1. Fetch PyPI JSON API metadata
  let meta = preloaded?.meta || null;
  if (!meta) {
    const url = version && version !== "latest"
      ? "https://pypi.org/pypi/" + encodeURIComponent(name) + "/" + encodeURIComponent(version) + "/json"
      : "https://pypi.org/pypi/" + encodeURIComponent(name) + "/json";
    let res;
    try {
      res = await fetch(url, { headers: { Accept: "application/json" } });
    } catch (e) {
      if (e?.name === "AbortError") throw e;
      throw new LookupError("network", "Couldn't check PyPI right now. Check your connection and try again.");
    }
    if (res.status === 404) throw new LookupError("not_found", "Could not find '" + name + (version !== "latest" ? "@" + version : "") + "' on PyPI. Check the package spelling or version number.");
    if (res.status === 429) throw new LookupError("network", "Couldn't check PyPI right now: the registry is limiting requests (HTTP 429). Try again shortly.");
    if (!res.ok) throw new LookupError("network", "Couldn't check PyPI right now: the registry returned HTTP " + res.status + ".");
    try {
      meta = await res.json();
    } catch (e) {
      if (e?.name === "AbortError") throw e;
      throw new LookupError("network", "Couldn't check PyPI right now: the registry response could not be read.");
    }
  }

  const resolvedName = meta.info?.name || name;
  const resolvedVersion = meta.info?.version || version;
  const files = (meta.urls || []).map((u) => ({
    filename: u.filename,
    packagetype: u.packagetype,
    url: u.url,
    size: u.size,
    sha256: u.digests?.sha256 || null,
    uploadTime: u.upload_time_iso_8601 || null,
    yanked: Boolean(u.yanked),
    yankedReason: u.yanked_reason || null,
  }));

  if (files.length === 0) {
    throw new LookupError("not_found", "No release files found on PyPI for " + resolvedName + " " + resolvedVersion);
  }

  const selectedFile =
    (filename ? files.find((f) => f.filename === filename) : null) ||
    files.find((f) => f.filename.endsWith(".whl")) ||
    files[0];

  const steps = [];

  // STEP 1: Wheel / distribution SHA-256
  let fileBytes = localFileBytes || preloaded?.fileBytes || null;
  let computedSha256Hex = null;
  let fileBytesSource = localFileBytes ? "local_file" : preloaded?.fileBytes ? "cached" : null;
  let corsBlocked = false;
  let fileTampered = false;

  if (!fileBytes && !skipFileDownload && selectedFile.url) {
    if (selectedFile.size && selectedFile.size > LARGE_WHEEL_LIMIT_BYTES) {
      steps.push({
        id: "file_integrity",
        number: 1,
        title: "Distribution file SHA-256",
        status: "not_checked",
        summary: "File is larger than 50 MB (" + (selectedFile.size / (1024 * 1024)).toFixed(1) + " MB); skipped in browser.",
        details: { filename: selectedFile.filename, expectedSha256: selectedFile.sha256, url: selectedFile.url },
      });
    } else {
      try {
        const fRes = await fetch(selectedFile.url);
        if (!fRes.ok) throw new Error("HTTP " + fRes.status);
        fileBytes = new Uint8Array(await fRes.arrayBuffer());
        fileBytesSource = "downloaded";
      } catch (e) {
        // In browsers, files.pythonhosted.org may not send CORS headers.
        corsBlocked = typeof window !== "undefined";
        steps.push({
          id: "file_integrity",
          number: 1,
          title: "Distribution file SHA-256",
          status: "not_checked",
          summary: corsBlocked
            ? "Not checked in browser: files.pythonhosted.org did not allow cross-origin download (CORS). Drop the downloaded file below or run the CLI to hash the bytes."
            : "Could not download file: " + e.message,
          details: {
            filename: selectedFile.filename,
            expectedSha256: selectedFile.sha256,
            url: selectedFile.url,
            corsBlocked,
            error: e.message,
          },
        });
      }
    }
  } else if (!fileBytes && skipFileDownload) {
    steps.push({
      id: "file_integrity",
      number: 1,
      title: "Distribution file SHA-256",
      status: "not_checked",
      summary: "File download skipped in quick scan mode.",
      details: { filename: selectedFile.filename, expectedSha256: selectedFile.sha256 },
    });
  }

  if (fileBytes) {
    let bytesToHash = fileBytes;
    let tamperOffset = null;
    let tamperHexBefore = null;
    let tamperHexAfter = null;
    if (tamper === "tarball") {
      tamperOffset = Math.floor(fileBytes.length / 2);
      tamperHexBefore = extractHexWindow(fileBytes, tamperOffset, 6);
      bytesToHash = flipOneByte(fileBytes, tamperOffset);
      tamperHexAfter = extractHexWindow(bytesToHash, tamperOffset, 6);
      fileTampered = true;
    }
    computedSha256Hex = bytesToHex(await sha256(bytesToHash));
    const ok = selectedFile.sha256 ? computedSha256Hex === selectedFile.sha256.toLowerCase() : false;
    steps.push({
      id: "file_integrity",
      number: 1,
      title: "Distribution file SHA-256",
      status: ok ? "verified" : "failed",
      summary: ok
        ? "Hashed " + bytesToHash.length.toLocaleString() + " bytes (" + fileBytesSource + "); SHA-256 matches PyPI release metadata."
        : fileTampered
          ? "Bit flipped at byte " + tamperOffset + ": SHA-256 no longer matches PyPI release metadata."
          : "Computed SHA-256 does not match PyPI release metadata.",
      details: {
        filename: selectedFile.filename,
        sizeBytes: bytesToHash.length,
        source: fileBytesSource,
        expectedSha256: selectedFile.sha256,
        computedSha256: computedSha256Hex,
        tamperOffset,
        tamperHexBefore,
        tamperHexAfter,
      },
    });
  }

  // 2. Fetch PEP 740 provenance from /integrity/<pkg>/<ver>/<filename>/provenance
  const provenanceUrl =
    "https://pypi.org/integrity/" +
    encodeURIComponent(resolvedName) +
    "/" +
    encodeURIComponent(resolvedVersion) +
    "/" +
    encodeURIComponent(selectedFile.filename) +
    "/provenance";

  let provData = preloaded?.provenance || null;
  let provNotFound = false;
  let provFetchError = null;

  if (!provData) {
    try {
      const pRes = await fetch(provenanceUrl, { headers: { Accept: "application/vnd.pypi.integrity.v1+json, application/json" } });
      if (pRes.status === 404) {
        provNotFound = true;
      } else if (pRes.status === 429) {
        provFetchError = "Rate limited (HTTP 429) by PyPI integrity API.";
      } else if (!pRes.ok) {
        provFetchError = "HTTP " + pRes.status + " fetching PyPI provenance";
      } else {
        provData = await pRes.json();
      }
    } catch (e) {
      provFetchError = "Network error fetching PyPI provenance: " + e.message;
    }
  }

  let publisher = null;
  let identity = null;
  let statement = null;
  let rekor = null;
  let certChain = null;

  if (provFetchError) {
    for (const [num, id, title] of [
      [2, "dsse_signature", "DSSE signature over PAE"],
      [3, "fulcio_chain", "Fulcio certificate chain to Sigstore trusted root"],
      [4, "cert_identity", "Certificate & publisher identity"],
      [5, "rekor_proof", "Rekor inclusion proof & signed checkpoint"],
      [6, "subject_binding", "Statement subject matches distribution file"],
    ]) {
      steps.push({ id, number: num, title, status: "not_checked", summary: provFetchError, details: {} });
    }
  } else if (provNotFound || !provData?.attestation_bundles?.length) {
    const neutralMsg = "No PEP 740 attestation was published for " + selectedFile.filename + " (HTTP 404 — neutral; many packages do not publish attestations yet).";
    for (const [num, id, title] of [
      [2, "dsse_signature", "DSSE signature over PAE"],
      [3, "fulcio_chain", "Fulcio certificate chain to Sigstore trusted root"],
      [4, "cert_identity", "Certificate & publisher identity"],
      [5, "rekor_proof", "Rekor inclusion proof & signed checkpoint"],
      [6, "subject_binding", "Statement subject matches distribution file"],
    ]) {
      steps.push({ id, number: num, title, status: "neutral", summary: neutralMsg, details: {} });
    }
  } else {
    const bundle0 = provData.attestation_bundles[0];
    publisher = bundle0.publisher || null;
    const rawAtt = bundle0.attestations?.[0];
    const att = applyTamperToPypiAttestation(rawAtt, tamper);

    // Construct standard DSSE envelope from PEP 740 envelope
    const dsseEnvelope = {
      payloadType: PYPI_DSSE_PAYLOAD_TYPE,
      payload: att?.envelope?.statement || "",
      signatures: att?.envelope?.signature ? [{ sig: att.envelope.signature }] : [],
    };

    let leafCert = null;
    let certParseErr = null;
    try {
      if (!att?.verification_material?.certificate) throw new Error("Missing certificate in verification_material");
      leafCert = parseX509Certificate(base64ToBytes(att.verification_material.certificate));
    } catch (e) {
      certParseErr = e.message;
    }

    // STEP 2: DSSE signature over PAE
    if (certParseErr || !leafCert) {
      steps.push({
        id: "dsse_signature",
        number: 2,
        title: "DSSE signature over PAE",
        status: "failed",
        summary: "Cannot verify DSSE signature: " + certParseErr,
        details: {},
      });
    } else {
      const dsseRes = await verifyDsseSignature(dsseEnvelope, leafCert.spkiRaw);
      steps.push({
        id: "dsse_signature",
        number: 2,
        title: "DSSE signature over PAE",
        status: dsseRes.ok ? "verified" : "failed",
        summary: dsseRes.ok
          ? "Verified " + dsseRes.algorithm + " signature over " + dsseRes.paeLength + "-byte DSSEv1 PAE (PEP 740 publish attestation)."
          : dsseRes.reason,
        details: {
          payloadType: PYPI_DSSE_PAYLOAD_TYPE,
          algorithm: dsseRes.algorithm || null,
          paeLength: dsseRes.paeLength || null,
        },
      });
    }

    // STEP 5 (run before step 3 to get verified signing time)
    const tlogEntry = att?.verification_material?.transparency_entries?.[0] || null;
    rekor = await verifyRekorEntry(tlogEntry, dsseEnvelope, trust.trustedRoot);
    let signingTime = rekor.ok ? rekor.integratedTime : null;
    let timestampSource = signingTime ? "rekor_integrated_time" : null;
    let tsaResult = null;
    const rfcTs = att?.verification_material?.timestamp_verification_data?.rfc3161_timestamps?.[0]?.signed_timestamp;
    const sigB64 = dsseEnvelope?.signatures?.[0]?.sig;
    if (rfcTs && sigB64) {
      tsaResult = await verifyRfc3161Timestamp(rfcTs, base64ToBytes(sigB64), trust.trustedRoot);
      if (tsaResult.ok && !signingTime) {
        signingTime = tsaResult.genTime;
        timestampSource = "rfc3161_tsa";
      }
    }

    // STEP 3: Fulcio certificate chain
    if (certParseErr || !leafCert) {
      steps.push({
        id: "fulcio_chain",
        number: 3,
        title: "Fulcio certificate chain to Sigstore trusted root",
        status: "failed",
        summary: "Certificate could not be parsed: " + certParseErr,
        details: {},
      });
    } else if (!signingTime) {
      const fallbackRes = await verifyFulcioChain(leafCert, [], trust.trustedRoot, leafCert.notBefore);
      steps.push({
        id: "fulcio_chain",
        number: 3,
        title: "Fulcio certificate chain to Sigstore trusted root",
        status: fallbackRes.ok ? "not_checked" : "failed",
        summary: fallbackRes.ok
          ? "Certificate chain links to Fulcio root, but signing time could not be trusted because Rekor verification did not pass."
          : fallbackRes.reason,
        details: { chain: fallbackRes.chain },
      });
    } else {
      certChain = await verifyFulcioChain(leafCert, [], trust.trustedRoot, signingTime);
      const fp = await getCertFingerprintSha256(leafCert);
      steps.push({
        id: "fulcio_chain",
        number: 3,
        title: "Signing certificate links to Sigstore's public root",
        status: certChain.ok ? "verified" : certChain.unknownRoot ? "not_checked" : "failed",
        summary: certChain.ok
          ? "Verified " + certChain.chain.length + "-cert chain to " + certChain.caUri + " (leaf valid at " + signingTime.toISOString() + ")."
          : certChain.reason,
        details: {
          fingerprintSha256: fp,
          signingTime: signingTime.toISOString(),
          timestampSource,
          tsaResult,
          leafNotBefore: leafCert.notBefore.toISOString(),
          leafNotAfter: leafCert.notAfter.toISOString(),
          chain: certChain.chain,
          tufSha256: trust.sigstore.tufSha256,
        },
      });
    }

    // STEP 4: Certificate identity & PyPI publisher match
    if (leafCert) {
      identity = extractFulcioIdentity(leafCert);
      const repoMatchesPublisher =
        !publisher?.repository ||
        !identity.repository ||
        identity.repository.toLowerCase() === publisher.repository.toLowerCase();
      steps.push({
        id: "cert_identity",
        number: 4,
        title: "Certificate & publisher identity",
        status: identity.issuer && repoMatchesPublisher ? "verified" : "failed",
        summary: identity.issuer && repoMatchesPublisher
          ? "Published from " + (identity.repository || publisher?.repository || identity.sanUri) + (identity.commit ? " @ " + identity.commit.slice(0, 10) : "") + " via " + identity.issuer + "."
          : "Certificate identity did not match PyPI publisher metadata.",
        details: { ...identity, publisher, repoMatchesPublisher },
      });
    } else {
      steps.push({
        id: "cert_identity",
        number: 4,
        title: "Certificate & publisher identity",
        status: "failed",
        summary: "No valid certificate to extract identity from.",
        details: { publisher },
      });
    }

    // STEP 5: Rekor proof
    steps.push({
      id: "rekor_proof",
      number: 5,
      title: "Recorded in the public transparency log",
      status: rekor.ok ? "verified" : rekor.unknownKey ? "not_checked" : "failed",
      summary: rekor.ok
        ? "Verified " + rekor.logVersion + " shard leaf #" + rekor.shardLeafIndex.toLocaleString() + " of " + rekor.treeSize.toLocaleString() + " (" + (rekor.merkle.steps.length - 1) + "-step Merkle path + signed checkpoint)."
        : rekor.reason,
      details: rekor,
    });

    // STEP 6: Statement subject matches file
    try {
      statement = JSON.parse(bytesToUtf8(base64ToBytes(dsseEnvelope.payload)));
      const subj = statement.subject?.[0];
      const nameMatch = subj?.name === selectedFile.filename;
      const stmtSha256 = subj?.digest?.sha256?.toLowerCase() || null;

      if (computedSha256Hex) {
        const digestMatch = stmtSha256 === computedSha256Hex.toLowerCase();
        const ok = nameMatch && digestMatch;
        steps.push({
          id: "subject_binding",
          number: 6,
          title: "Statement subject matches distribution file",
          status: ok ? "verified" : "failed",
          summary: ok
            ? "Statement subject " + subj.name + " and SHA-256 match the hashed distribution file."
            : !nameMatch
              ? "Statement subject filename (" + subj?.name + ") does not match " + selectedFile.filename
              : "Statement subject SHA-256 does not match the hashed file's SHA-256.",
          details: {
            subjectName: subj?.name,
            expectedFilename: selectedFile.filename,
            nameMatch,
            statementSha256: stmtSha256,
            hashedSha256: computedSha256Hex,
            digestMatch,
            predicateType: statement.predicateType,
          },
        });
      } else {
        // File bytes were not hashed (e.g. CORS on files.pythonhosted.org)
        // Check against PyPI JSON API digest, but mark not_checked for actual file bytes!
        const apiDigestMatch = selectedFile.sha256 && stmtSha256 === selectedFile.sha256.toLowerCase();
        steps.push({
          id: "subject_binding",
          number: 6,
          title: "Statement subject matches distribution file",
          status: nameMatch && apiDigestMatch ? "not_checked" : "failed",
          summary: nameMatch && apiDigestMatch
            ? "Subject filename and SHA-256 match PyPI API metadata, but wheel bytes were not hashed in browser (drop file locally or use CLI for full byte binding)."
            : !nameMatch
              ? "Statement subject filename (" + subj?.name + ") does not match " + selectedFile.filename
              : "Statement subject SHA-256 does not match PyPI API metadata digest.",
          details: {
            subjectName: subj?.name,
            expectedFilename: selectedFile.filename,
            nameMatch,
            statementSha256: stmtSha256,
            apiMetadataSha256: selectedFile.sha256,
            apiDigestMatch,
            predicateType: statement.predicateType,
          },
        });
      }
    } catch (e) {
      steps.push({
        id: "subject_binding",
        number: 6,
        title: "Statement subject matches distribution file",
        status: "failed",
        summary: "Could not parse PEP 740 statement JSON: " + e.message,
        details: {},
      });
    }
  }

  const hasFailure = steps.some((s) => s.status === "failed");
  const hasAttestation = !provNotFound && Boolean(provData?.attestation_bundles?.length);
  const allVerified = hasAttestation && steps.every((s) => s.status === "verified");
  const cryptoVerifiedButFileNotChecked =
    hasAttestation &&
    !hasFailure &&
    steps.filter((s) => s.id !== "file_integrity" && s.id !== "subject_binding").every((s) => s.status === "verified") &&
    steps.some((s) => s.status === "not_checked");

  let overallStatus;
  let overallLabel;
  if (hasFailure) {
    overallStatus = "failed";
    overallLabel = tamper ? "Verification broken (tamper test)" : "Verification failed";
  } else if (allVerified) {
    overallStatus = "verified";
    overallLabel = "PEP 740 provenance verified";
  } else if (cryptoVerifiedButFileNotChecked) {
    overallStatus = "partial";
    overallLabel = "Attestation verified (wheel bytes not checked in browser)";
  } else if (!hasAttestation) {
    overallStatus = "no_attestation";
    overallLabel = "No PEP 740 attestation published";
  } else {
    overallStatus = "partial";
    overallLabel = "Partially checked";
  }

  const declaredRepo = extractDeclaredRepo("pypi", meta?.info || {});
  const repoComparison = compareDeclaredAndVerifiedRepo(declaredRepo, identity?.repository || publisher?.repository || null, identity?.issuer || publisher?.kind || "");

  return {
    ecosystem: "pypi",
    repoComparison,
    name: resolvedName,
    version: resolvedVersion,
    filename: selectedFile.filename,
    files,
    tamper: tamper || null,
    overallStatus,
    overallLabel,
    elapsedMs: Date.now() - startedAt,
    registryUrl: "https://pypi.org/project/" + resolvedName + "/" + resolvedVersion + "/",
    fileUrl: selectedFile.url,
    provenanceUrl,
    hasAttestation,
    attestationCount: (provData?.attestation_bundles || []).reduce((n, b) => n + (b.attestations?.length || 0), 0),
    yanked: Boolean(meta.info?.yanked || selectedFile.yanked),
    yankedReason: meta.info?.yanked_reason || selectedFile.yankedReason || null,
    corsBlocked,
    publisher,
    identity,
    statement,
    rekor,
    certChain,
    steps,
    _cached: {
      meta,
      fileBytes,
      provenance: provData,
    },
  };
}
