// Rekor v1 & v2 transparency log verification:
// - RFC 6962 Merkle Tree inclusion proof
// - C2SP signed checkpoint verification (ECDSA P-256 and Ed25519)
// - Signed Entry Timestamp (SET) verification when present
// - Entry-to-DSSE envelope binding check

import { derEcdsaToP1363 } from "./asn1.js";
import { buildDssePae } from "./dsse.js";
import {
  base64ToBytes,
  bytesEqual,
  bytesToBase64,
  bytesToHex,
  bytesToUtf8,
  canonicalJson,
  concatBytes,
  hexToBytes,
  importPublicKeySpki,
  sha256,
  sha384,
  utf8ToBytes,
} from "./crypto-utils.js";

// RFC 6962 Merkle tree inclusion proof
export async function verifyMerkleInclusionProof(leafDataBytes, logIndex, treeSize, proofHashesB64, expectedRootB64) {
  const index = BigInt(logIndex);
  const size = BigInt(treeSize);
  if (index < 0n || size <= 0n || index >= size) {
    return { ok: false, reason: "Invalid logIndex (" + logIndex + ") for treeSize (" + treeSize + ")", steps: [] };
  }

  const leafHash = await sha256(concatBytes(new Uint8Array([0x00]), leafDataBytes));
  let curHash = leafHash;
  let fn = index;
  let sn = size - 1n;
  const steps = [{ level: 0, side: "leaf", hashHex: bytesToHex(leafHash) }];

  for (let i = 0; i < proofHashesB64.length; i++) {
    const sibling = base64ToBytes(proofHashesB64[i]);
    if (sibling.length !== 32) {
      return { ok: false, reason: "Inclusion proof hash #" + i + " is not 32 bytes", steps };
    }
    let combined;
    let side;
    if ((fn & 1n) === 1n || fn === sn) {
      // Sibling is on the left
      combined = concatBytes(new Uint8Array([0x01]), sibling, curHash);
      side = "left";
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      // Sibling is on the right
      combined = concatBytes(new Uint8Array([0x01]), curHash, sibling);
      side = "right";
    }
    curHash = await sha256(combined);
    steps.push({
      level: i + 1,
      side,
      siblingHex: bytesToHex(sibling),
      hashHex: bytesToHex(curHash),
    });
    fn >>= 1n;
    sn >>= 1n;
  }

  if (sn !== 0n) {
    return { ok: false, reason: "Inclusion proof had too few hashes for treeSize " + treeSize, steps };
  }

  const expectedRoot = base64ToBytes(expectedRootB64);
  const matched = bytesEqual(curHash, expectedRoot);
  return {
    ok: matched,
    computedRootHex: bytesToHex(curHash),
    expectedRootHex: bytesToHex(expectedRoot),
    leafHashHex: bytesToHex(leafHash),
    steps,
    reason: matched ? null : "Computed Merkle root does not match inclusionProof.rootHash",
  };
}

// Parse & verify C2SP signed note checkpoint
export async function verifySignedCheckpoint(checkpointEnvelope, expectedTreeSize, expectedRootB64, tlogEntryInRoot) {
  if (typeof checkpointEnvelope !== "string" || !checkpointEnvelope.includes("\n\n")) {
    return { ok: false, reason: "Malformed checkpoint: missing blank line separating note body and signatures" };
  }
  const splitIdx = checkpointEnvelope.indexOf("\n\n");
  const noteBody = checkpointEnvelope.slice(0, splitIdx);
  const sigSection = checkpointEnvelope.slice(splitIdx + 2).trim();
  const bodyLines = noteBody.split("\n");
  if (bodyLines.length < 3) {
    return { ok: false, reason: "Checkpoint body must have at least 3 lines (origin, treeSize, rootHash)" };
  }

  const origin = bodyLines[0];
  const cpTreeSize = bodyLines[1];
  const cpRootB64 = bodyLines[2];

  if (String(expectedTreeSize) !== String(cpTreeSize)) {
    return {
      ok: false,
      reason: "Checkpoint treeSize (" + cpTreeSize + ") does not match inclusionProof.treeSize (" + expectedTreeSize + ")",
    };
  }
  if (!bytesEqual(base64ToBytes(cpRootB64), base64ToBytes(expectedRootB64))) {
    return {
      ok: false,
      reason: "Checkpoint rootHash does not match inclusionProof.rootHash",
    };
  }

  const spkiBytes = base64ToBytes(tlogEntryInRoot.publicKey.rawBytes);
  const keyIdBytes = base64ToBytes(tlogEntryInRoot.logId.keyId);
  const keyDetails = tlogEntryInRoot.publicKey.keyDetails || null;
  const { key, alg } = await importPublicKeySpki(spkiBytes, keyDetails);

  // C2SP note signature is over noteBody + "\n"
  const signedBytes = utf8ToBytes(noteBody + "\n");
  const sigLines = sigSection.split("\n").filter((l) => l.trim().length > 0);
  if (sigLines.length === 0) {
    return { ok: false, reason: "Checkpoint contains no signature lines" };
  }

  let matchedKeyHint = false;
  for (const line of sigLines) {
    // Format: "— <origin> <base64>" (em-dash U+2014)
    const parts = line.trim().split(/\s+/);
    if (parts.length < 3 || parts[0] !== "\u2014") continue;
    const raw = base64ToBytes(parts[parts.length - 1]);
    if (raw.length <= 4) continue;
    const keyHint = raw.subarray(0, 4);
    const sigBytes = raw.subarray(4);

    // Check 4-byte key hint against logId[0..4] (which is SHA-256(spki)[0..4])
    const hintMatches = bytesEqual(keyHint, keyIdBytes.subarray(0, 4));
    if (hintMatches) matchedKeyHint = true;

    try {
      let ok = false;
      if (alg.name === "ECDSA") {
        const compLen = alg.namedCurve === "P-384" ? 48 : 32;
        const hash = alg.namedCurve === "P-384" ? "SHA-384" : "SHA-256";
        const rawSig = sigBytes.length === compLen * 2 ? sigBytes : derEcdsaToP1363(sigBytes, compLen);
        ok = await crypto.subtle.verify({ name: "ECDSA", hash }, key, rawSig, signedBytes);
      } else if (alg.name === "Ed25519") {
        ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, signedBytes);
      }
      if (ok && hintMatches) {
        return {
          ok: true,
          origin,
          treeSize: Number(cpTreeSize),
          rootHashB64: cpRootB64,
          algorithm: alg.namedCurve ? alg.name + " " + alg.namedCurve : alg.name,
          keyHintHex: bytesToHex(keyHint),
        };
      }
    } catch {
      // continue checking other signature lines
    }
  }

  return {
    ok: false,
    reason: matchedKeyHint
      ? "Checkpoint cryptographic signature failed verification"
      : "No checkpoint signature matched the trusted Rekor log key hint",
    origin,
  };
}

// Verify Rekor v1 Signed Entry Timestamp (SET) when inclusionPromise is present
export async function verifySignedEntryTimestamp(tlogEntry, tlogEntryInRoot) {
  const setB64 = tlogEntry?.inclusionPromise?.signedEntryTimestamp;
  if (!setB64) {
    return { status: "not_present", ok: null, reason: "No SET in bundle (Rekor v2 / inclusion-proof-only bundle)" };
  }

  const spkiBytes = base64ToBytes(tlogEntryInRoot.publicKey.rawBytes);
  const keyDetails = tlogEntryInRoot.publicKey.keyDetails || null;
  const { key, alg } = await importPublicKeySpki(spkiBytes, keyDetails);

  const logIdHex = bytesToHex(base64ToBytes(tlogEntry.logId.keyId));
  const payloadObj = {
    body: tlogEntry.canonicalizedBody,
    integratedTime: Number(tlogEntry.integratedTime),
    logID: logIdHex,
    logIndex: Number(tlogEntry.logIndex),
  };
  const payloadBytes = utf8ToBytes(canonicalJson(payloadObj));
  const sigBytes = base64ToBytes(setB64);

  try {
    let ok = false;
    if (alg.name === "ECDSA") {
      const compLen = alg.namedCurve === "P-384" ? 48 : 32;
      const hash = alg.namedCurve === "P-384" ? "SHA-384" : "SHA-256";
      const rawSig = sigBytes.length === compLen * 2 ? sigBytes : derEcdsaToP1363(sigBytes, compLen);
      ok = await crypto.subtle.verify({ name: "ECDSA", hash }, key, rawSig, payloadBytes);
    } else if (alg.name === "Ed25519") {
      ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, payloadBytes);
    }
    return ok
      ? { status: "verified", ok: true }
      : { status: "failed", ok: false, reason: "SET signature did not verify" };
  } catch (e) {
    return { status: "failed", ok: false, reason: "SET verification error: " + e.message };
  }
}

// Verify that Rekor entry's canonicalizedBody actually binds our DSSE envelope
export async function verifyRekorEntryBinding(canonicalizedBodyBytes, dsseEnvelope) {
  let bodyObj;
  try {
    bodyObj = JSON.parse(bytesToUtf8(canonicalizedBodyBytes));
  } catch {
    return { ok: false, reason: "Rekor canonicalizedBody is not valid JSON" };
  }

  const kind = bodyObj.kind;
  const spec = bodyObj.spec || {};
  const payloadBytes = base64ToBytes(dsseEnvelope.payload);
  const payloadSha256Hex = bytesToHex(await sha256(payloadBytes));
  const dsseSigs = (dsseEnvelope.signatures || []).map((s) => s.sig);

  if (kind === "dsse") {
    // Rekor v1 dsse v0.0.1: spec.payloadHash.value (hex), spec.signatures[].signature (b64)
    // Rekor v2 dsse v0.0.2: spec.dsseV002.payloadHash.digest (b64) & signatures[].content (b64)
    const v2 = spec.dsseV002;
    if (v2) {
      const entryDigest = v2.payloadHash?.digest ? bytesToHex(base64ToBytes(v2.payloadHash.digest)) : null;
      if (entryDigest !== payloadSha256Hex) {
        return { ok: false, reason: "Rekor v2 DSSE entry payloadHash does not match DSSE envelope payload" };
      }
      const entrySigs = (v2.signatures || []).map((s) => s.content);
      const sigMatch = dsseSigs.some((s) => entrySigs.includes(s));
      if (!sigMatch) {
        return { ok: false, reason: "Rekor v2 DSSE entry signature does not match DSSE envelope signature" };
      }
      return { ok: true, kind: "dsse/v0.0.2", payloadSha256Hex };
    }

    const entryHash = spec.payloadHash?.value?.toLowerCase();
    if (entryHash !== payloadSha256Hex) {
      return { ok: false, reason: "Rekor DSSE entry payloadHash does not match DSSE envelope payload" };
    }
    const entrySigs = (spec.signatures || []).map((s) => s.signature);
    const sigMatch = dsseSigs.some((s) => entrySigs.includes(s));
    if (!sigMatch) {
      return { ok: false, reason: "Rekor DSSE entry signature does not match DSSE envelope signature" };
    }
    return { ok: true, kind: "dsse/" + (bodyObj.apiVersion || "0.0.1"), payloadSha256Hex };
  }

  if (kind === "intoto") {
    // intoto v0.0.2: spec.content.payloadHash.value (hex), spec.content.envelope.signatures[].sig (base64 or double-base64)
    const entryHash = spec.content?.payloadHash?.value?.toLowerCase();
    if (entryHash && entryHash !== payloadSha256Hex) {
      return { ok: false, reason: "Rekor intoto entry payloadHash does not match DSSE envelope payload" };
    }
    const envHash = spec.content?.hash?.value?.toLowerCase();
    if (!entryHash && !envHash) {
      return { ok: false, reason: "Rekor intoto entry missing payload hash" };
    }
    const envSigs = (spec.content?.envelope?.signatures || []).map((s) => s.sig).filter(Boolean);
    if (envSigs.length > 0) {
      const sigMatch = dsseSigs.some((s) => envSigs.includes(s) || envSigs.includes(bytesToBase64(utf8ToBytes(s))));
      if (!sigMatch) {
        return { ok: false, reason: "Rekor intoto entry signature does not match DSSE envelope signature" };
      }
    }
    return { ok: true, kind: "intoto/" + (bodyObj.apiVersion || "0.0.2"), payloadSha256Hex };
  }

  if (kind === "hashedrekord") {
    const hr2 = spec.hashedRekordV002;
    if (hr2) {
      const paeBytes = buildDssePae(dsseEnvelope.payloadType, payloadBytes);
      const algName = hr2.data?.algorithm || "SHA2_256";
      const paeDigestBytes = algName === "SHA2_384" ? await sha384(paeBytes) : await sha256(paeBytes);
      const paeDigestHex = bytesToHex(paeDigestBytes);
      const entryDigest = hr2.data?.digest ? bytesToHex(base64ToBytes(hr2.data.digest)) : null;
      if (entryDigest !== paeDigestHex) {
        return { ok: false, reason: "Rekor v2 hashedrekord digest does not match " + algName + "(DSSE PAE)" };
      }
      const entrySig = hr2.signature?.content || null;
      if (!entrySig || !dsseSigs.includes(entrySig)) {
        return { ok: false, reason: "Rekor v2 hashedrekord signature does not match DSSE envelope signature" };
      }
      return { ok: true, kind: "hashedrekord/v0.0.2", payloadSha256Hex };
    }
  }

  return { ok: false, reason: "Unsupported Rekor entry kind for DSSE binding: " + kind };
}

// Complete Rekor verification for a single tlogEntry
export async function verifyRekorEntry(tlogEntry, dsseEnvelope, trustedRoot) {
  if (!tlogEntry) {
    return { ok: false, reason: "No transparency log entry present in bundle" };
  }
  const keyId = tlogEntry.logId?.keyId;
  if (!keyId) {
    return { ok: false, reason: "Transparency log entry missing logId.keyId" };
  }

  // Find matching log in trustedRoot.tlogs
  const tlogConfig = (trustedRoot?.tlogs || []).find((t) => t.logId?.keyId === keyId);
  if (!tlogConfig) {
    return { ok: false, unknownKey: true, reason: "Transparency log key is not in our bundled Sigstore trust root (refresh trust roots to check): " + keyId };
  }

  const canonicalBytes = base64ToBytes(tlogEntry.canonicalizedBody || "");
  if (canonicalBytes.length === 0) {
    return { ok: false, reason: "Transparency log entry missing canonicalizedBody" };
  }

  // 1. Entry binding to DSSE envelope
  const binding = await verifyRekorEntryBinding(canonicalBytes, dsseEnvelope);
  if (!binding.ok) {
    return { ok: false, reason: binding.reason, logBaseUrl: tlogConfig.baseUrl };
  }

  // 2. Merkle inclusion proof
  const ip = tlogEntry.inclusionProof;
  if (!ip || !ip.rootHash || !ip.treeSize) {
    return { ok: false, reason: "Transparency log entry missing inclusionProof", logBaseUrl: tlogConfig.baseUrl };
  }

  const merkle = await verifyMerkleInclusionProof(
    canonicalBytes,
    ip.logIndex ?? tlogEntry.logIndex,
    ip.treeSize,
    ip.hashes || [],
    ip.rootHash
  );
  if (!merkle.ok) {
    return { ok: false, reason: merkle.reason, merkle, logBaseUrl: tlogConfig.baseUrl };
  }

  // 3. Signed checkpoint
  const cpEnvelope = ip.checkpoint?.envelope;
  if (!cpEnvelope) {
    return { ok: false, reason: "Transparency log inclusionProof missing signed checkpoint", merkle, logBaseUrl: tlogConfig.baseUrl };
  }

  const checkpoint = await verifySignedCheckpoint(cpEnvelope, ip.treeSize, ip.rootHash, tlogConfig);
  if (!checkpoint.ok) {
    return { ok: false, reason: checkpoint.reason, merkle, checkpoint, logBaseUrl: tlogConfig.baseUrl };
  }

  // 4. Optional SET verification
  const setRes = await verifySignedEntryTimestamp(tlogEntry, tlogConfig);
  if (setRes.status === "failed") {
    return { ok: false, reason: setRes.reason, merkle, checkpoint, set: setRes, logBaseUrl: tlogConfig.baseUrl };
  }

  const integratedTimeSec = Number(tlogEntry.integratedTime);
  const integratedTime = Number.isFinite(integratedTimeSec) && integratedTimeSec > 0
    ? new Date(integratedTimeSec * 1000)
    : null;

  const globalLogIndex = Number(tlogEntry.logIndex);
  const shardLeafIndex = Number(ip.logIndex ?? tlogEntry.logIndex);
  return {
    ok: true,
    logBaseUrl: tlogConfig.baseUrl,
    logVersion: tlogConfig.publicKey?.keyDetails === "PKIX_ED25519" ? "Rekor v2 (Ed25519)" : "Rekor v1 (ECDSA P-256)",
    logIndex: globalLogIndex,
    globalLogIndex,
    shardLeafIndex,
    treeSize: Number(ip.treeSize),
    integratedTime,
    integratedTimeIso: integratedTime ? integratedTime.toISOString() : null,
    binding,
    merkle,
    checkpoint,
    checkpointEnvelope: cpEnvelope,
    set: setRes,
    rekorSearchUrl: tlogConfig.baseUrl.includes("rekor.sigstore.dev")
      ? "https://search.sigstore.dev/?logIndex=" + encodeURIComponent(String(tlogEntry.logIndex))
      : null,
  };
}
