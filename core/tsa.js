// Pure-WebCrypto RFC 3161 Timestamp Token (CMS SignedData + TSTInfo) verifier.
// Verifies messageImprint, CMS SignerInfo signature, TSA certificate chain to trustedRoot.timestampAuthorities,
// id-kp-timeStamping EKU (1.3.6.1.5.5.7.3.8), and TSA certificate validity at genTime.

import { parseDer, decodeOid, decodeDerTime, derEcdsaToP1363 } from "./asn1.js";
import { parseX509Certificate, verifyCertSignedBy } from "./x509.js";
import { base64ToBytes, bytesToHex, importPublicKeySpki } from "./crypto-utils.js";

const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
const OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";

const HASH_OIDS = {
  "2.16.840.1.101.3.4.2.1": "SHA-256",
  "2.16.840.1.101.3.4.2.2": "SHA-384",
  "2.16.840.1.101.3.4.2.3": "SHA-512",
};

const SIG_ALG_OIDS = {
  "1.2.840.10045.4.3.2": { family: "ECDSA", hash: "SHA-256" },
  "1.2.840.10045.4.3.3": { family: "ECDSA", hash: "SHA-384" },
  "1.2.840.10045.4.3.4": { family: "ECDSA", hash: "SHA-512" },
  "1.2.840.10045.2.1": { family: "ECDSA", hash: null }, // id-ecPublicKey (use digestAlgorithm)
  "1.2.840.113549.1.1.1": { family: "RSA", hash: null }, // rsaEncryption (use digestAlgorithm)
  "1.2.840.113549.1.1.11": { family: "RSA", hash: "SHA-256" },
  "1.2.840.113549.1.1.12": { family: "RSA", hash: "SHA-384" },
  "1.2.840.113549.1.1.13": { family: "RSA", hash: "SHA-512" },
};

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function digestBytes(hashName, bytes) {
  return new Uint8Array(await crypto.subtle.digest(hashName, bytes));
}

function extractOctetStringBytes(node) {
  if (node.tagByte === 0x04) return node.value;
  if (node.tagByte === 0x24 && node.children) {
    // Constructed OCTET STRING: concatenate chunks
    const parts = node.children.map((c) => extractOctetStringBytes(c));
    const total = parts.reduce((n, p) => n + p.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) { out.set(p, off); off += p.length; }
    return out;
  }
  throw new Error("Expected OCTET STRING");
}

function parseContentInfoFromToken(tokenBytes) {
  const root = parseDer(tokenBytes);
  if (root.tagByte !== 0x30 || !root.children?.length) {
    throw new Error("RFC 3161 token is not a DER SEQUENCE");
  }
  // Case 1: Raw ContentInfo { contentType OID, [0] EXPLICIT content }
  if (root.children[0].tagByte === 0x06) {
    return root;
  }
  // Case 2: TimeStampResp { status PKIStatusInfo, timeStampToken ContentInfo }
  if (root.children[0].tagByte === 0x30 && root.children.length >= 2 && root.children[1].tagByte === 0x30) {
    const statusInt = root.children[0].children?.[0];
    if (statusInt?.tagByte === 0x02) {
      const statusVal = statusInt.value[0];
      if (statusVal !== 0 && statusVal !== 1) {
        throw new Error("TimeStampResp status rejected: " + statusVal);
      }
    }
    return root.children[1];
  }
  throw new Error("Unrecognized RFC 3161 DER structure");
}

function parseTstInfo(eContentBytes) {
  const seq = parseDer(eContentBytes);
  if (seq.tagByte !== 0x30 || !seq.children || seq.children.length < 5) {
    throw new Error("Invalid TSTInfo SEQUENCE");
  }
  // TSTInfo ::= SEQUENCE { version INTEGER, policy TSAPolicyId, messageImprint MessageImprint, serialNumber INTEGER, genTime GeneralizedTime, ... }
  const msgImprint = seq.children[2];
  if (msgImprint.tagByte !== 0x30 || !msgImprint.children || msgImprint.children.length < 2) {
    throw new Error("Invalid MessageImprint in TSTInfo");
  }
  const hashAlgNode = msgImprint.children[0];
  const hashOidNode = hashAlgNode.children?.[0];
  if (!hashOidNode || hashOidNode.tagByte !== 0x06) throw new Error("Missing MessageImprint hashAlgorithm OID");
  const hashAlgOid = decodeOid(hashOidNode.value);
  const hashName = HASH_OIDS[hashAlgOid];
  if (!hashName) throw new Error("Unsupported TSTInfo hash algorithm OID: " + hashAlgOid);

  const hashedMessage = extractOctetStringBytes(msgImprint.children[1]);
  const genTimeNode = seq.children[4];
  if (genTimeNode.tagByte !== 0x18) throw new Error("Missing GeneralizedTime genTime in TSTInfo");
  const genTime = decodeDerTime(genTimeNode);
  if (!(genTime instanceof Date) || Number.isNaN(genTime.getTime())) {
    throw new Error("Invalid genTime in TSTInfo");
  }

  return { hashName, hashAlgOid, hashedMessage, genTime };
}

function matchSignerCert(sidNode, certs) {
  // SignerIdentifier ::= CHOICE { issuerAndSerialNumber SEQUENCE, subjectKeyIdentifier [0] IMPLICIT OCTET STRING }
  if (sidNode.tagByte === 0x30 && sidNode.children?.length >= 2) {
    const serialNode = sidNode.children[1];
    const serialHex = bytesToHex(serialNode.value);
    const issuerRaw = sidNode.children[0].raw;
    for (const c of certs) {
      if (c.serialHex === serialHex && bytesEqual(c.issuer.raw, issuerRaw)) return c;
    }
    // Fallback on serial match if issuer encoding varies slightly
    for (const c of certs) {
      if (c.serialHex === serialHex) return c;
    }
  } else if (sidNode.tagByte === 0x80) {
    const skiHex = bytesToHex(sidNode.value);
    for (const c of certs) {
      const ext = c.extensions?.["2.5.29.14"]; // subjectKeyIdentifier
      if (ext) {
        const inner = parseDer(ext.valueBytes);
        const cSki = bytesToHex(inner.value);
        if (cSki === skiHex) return c;
      }
    }
  }
  return null;
}

export async function verifyTsaChain(leafCert, embeddedCerts, trustedRoot, genTime) {
  const authorities = trustedRoot?.timestampAuthorities || [];
  if (authorities.length === 0) {
    return { ok: false, unknownRoot: true, reason: "Trusted root contains no timestampAuthorities" };
  }

  // Leaf must have id-kp-timeStamping EKU
  if (!leafCert.eku.includes(OID_EKU_TIMESTAMPING)) {
    return { ok: false, reason: "TSA signing certificate lacks id-kp-timeStamping EKU" };
  }
  if (genTime < leafCert.notBefore || genTime > leafCert.notAfter) {
    return {
      ok: false,
      reason: "TSA signing certificate was not valid at genTime " + genTime.toISOString(),
    };
  }

  let sawAnyAuthority = false;
  let lastReason = "TSA certificate chain did not match any trusted timestamp authority";

  for (const tsa of authorities) {
    const rawList = tsa.certChain?.certificates || [];
    if (rawList.length === 0) continue;
    sawAnyAuthority = true;

    const authorityCerts = [];
    try {
      for (const item of rawList) authorityCerts.push(parseX509Certificate(base64ToBytes(item.rawBytes)));
    } catch { continue; }

    // Check if leaf itself is directly pinned in authority chain (common for single-cert TSA roots)
    for (const ac of authorityCerts) {
      if (bytesEqual(ac.raw, leafCert.raw)) {
        // Walk upward through remaining authorityCerts if any
        const rest = authorityCerts.filter((x) => !bytesEqual(x.raw, leafCert.raw));
        let cur = leafCert;
        let chainOk = true;
        const used = [cur];
        for (let depth = 0; depth < 5; depth++) {
          if (bytesEqual(cur.subject.raw, cur.issuer.raw)) {
            if (await verifyCertSignedBy(cur, cur)) {
              return { ok: true, chainLength: used.length, uri: tsa.uri || null };
            }
          }
          let parent = null;
          for (const cand of rest) {
            if (bytesEqual(cand.subject.raw, cur.issuer.raw) && (await verifyCertSignedBy(cur, cand))) {
              parent = cand;
              break;
            }
          }
          if (!parent) { chainOk = false; break; }
          if (!parent.basicConstraints.isCA) { chainOk = false; lastReason = "TSA parent lacks CA basicConstraints"; break; }
          if (genTime < parent.notBefore || genTime > parent.notAfter) { chainOk = false; lastReason = "TSA parent not valid at genTime"; break; }
          used.push(parent);
          cur = parent;
        }
        if (chainOk && bytesEqual(cur.subject.raw, cur.issuer.raw)) {
          return { ok: true, chainLength: used.length, uri: tsa.uri || null };
        }
      }
    }

    // Build pool of intermediates (embedded + authority certs) and roots (self-signed authority certs)
    const roots = authorityCerts.filter((c) => bytesEqual(c.subject.raw, c.issuer.raw));
    const pool = [...embeddedCerts.filter((c) => !bytesEqual(c.raw, leafCert.raw)), ...authorityCerts];

    let cur = leafCert;
    const seen = new Set([bytesToHex(leafCert.raw.subarray(0, 32))]);
    let depth = 0;
    while (depth++ < 6) {
      // Check if signed by a trusted root
      for (const root of roots) {
        if (bytesEqual(root.subject.raw, cur.issuer.raw)) {
          if (await verifyCertSignedBy(cur, root)) {
            if (!root.basicConstraints.isCA) {
              lastReason = "TSA root certificate lacks CA basicConstraints";
              break;
            }
            if (genTime < root.notBefore || genTime > root.notAfter) {
              lastReason = "TSA root certificate not valid at genTime";
              break;
            }
            return { ok: true, chainLength: depth + 1, uri: tsa.uri || null };
          }
        }
      }
      // Otherwise find next intermediate
      let nextParent = null;
      for (const cand of pool) {
        const key = bytesToHex(cand.raw.subarray(0, 32));
        if (seen.has(key)) continue;
        if (bytesEqual(cand.subject.raw, cur.issuer.raw) && cand.basicConstraints.isCA) {
          if (genTime >= cand.notBefore && genTime <= cand.notAfter && (await verifyCertSignedBy(cur, cand))) {
            nextParent = cand;
            seen.add(key);
            break;
          }
        }
      }
      if (!nextParent) break;
      cur = nextParent;
    }
  }

  return { ok: false, unknownRoot: !sawAnyAuthority, reason: lastReason };
}

/**
 * Verifies an RFC 3161 timestamp token (base64 DER) over targetBytes (the DSSE signature bytes).
 */
export async function verifyRfc3161Timestamp(signedTimestampB64, targetBytes, trustedRoot) {
  try {
    const tokenBytes = base64ToBytes(signedTimestampB64);
    const contentInfo = parseContentInfoFromToken(tokenBytes);
    const ctOid = decodeOid(contentInfo.children[0].value);
    if (ctOid !== OID_SIGNED_DATA) {
      return { ok: false, reason: "RFC 3161 ContentInfo is not SignedData (" + ctOid + ")" };
    }
    const signedDataWrap = contentInfo.children[1];
    if (!signedDataWrap || signedDataWrap.tagByte !== 0xa0 || !signedDataWrap.children?.[0]) {
      return { ok: false, reason: "Missing SignedData [0] EXPLICIT wrapper" };
    }
    const signedData = signedDataWrap.children[0];
    if (signedData.tagByte !== 0x30 || !signedData.children || signedData.children.length < 4) {
      return { ok: false, reason: "Malformed CMS SignedData SEQUENCE" };
    }

    // SignedData ::= SEQUENCE { version, digestAlgorithms SET, encapContentInfo SEQUENCE, [0] IMPLICIT certificates OPTIONAL, [1] IMPLICIT crls OPTIONAL, signerInfos SET }
    const encap = signedData.children[2];
    if (encap.tagByte !== 0x30 || !encap.children || encap.children.length < 2) {
      return { ok: false, reason: "Malformed encapContentInfo" };
    }
    const eContentTypeOid = decodeOid(encap.children[0].value);
    if (eContentTypeOid !== OID_TST_INFO) {
      return { ok: false, reason: "encapContentInfo is not id-ct-TSTInfo (" + eContentTypeOid + ")" };
    }
    const eContentWrap = encap.children[1];
    if (eContentWrap.tagByte !== 0xa0 || !eContentWrap.children?.[0]) {
      return { ok: false, reason: "Missing TSTInfo eContent OCTET STRING" };
    }
    const eContentBytes = extractOctetStringBytes(eContentWrap.children[0]);

    // 1. Parse TSTInfo and verify messageImprint against targetBytes
    const tst = parseTstInfo(eContentBytes);
    const actualImprint = await digestBytes(tst.hashName, targetBytes);
    if (!bytesEqual(actualImprint, tst.hashedMessage)) {
      return {
        ok: false,
        reason: "RFC 3161 messageImprint (" + tst.hashName + ") does not match DSSE signature bytes",
      };
    }

    // 2. Collect embedded certificates ([0] IMPLICIT) and signerInfos (SET)
    const embeddedCerts = [];
    let signerInfosNode = null;
    for (let i = 3; i < signedData.children.length; i++) {
      const ch = signedData.children[i];
      if (ch.tagByte === 0xa0 && ch.children) {
        for (const certNode of ch.children) {
          if (certNode.tagByte === 0x30) {
            try {
              embeddedCerts.push(parseX509Certificate(certNode.raw));
            } catch { /* skip non-X509 */ }
          }
        }
      } else if (ch.tagByte === 0x31) {
        signerInfosNode = ch;
      }
    }
    if (!signerInfosNode || !signerInfosNode.children?.length) {
      return { ok: false, reason: "CMS SignedData contains no SignerInfo" };
    }

    // Also include trustedRoot TSA certs as candidate pool for signer lookup when not embedded
    const rootCertPool = [...embeddedCerts];
    for (const tsa of (trustedRoot?.timestampAuthorities || [])) {
      for (const item of (tsa.certChain?.certificates || [])) {
        try { rootCertPool.push(parseX509Certificate(base64ToBytes(item.rawBytes))); } catch {}
      }
    }

    const signerInfo = signerInfosNode.children[0];
    if (signerInfo.tagByte !== 0x30 || !signerInfo.children || signerInfo.children.length < 5) {
      return { ok: false, reason: "Malformed CMS SignerInfo" };
    }
    // SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, [0] IMPLICIT signedAttrs OPTIONAL, signatureAlgorithm, signature OCTET STRING, ... }
    let idx = 1;
    const sidNode = signerInfo.children[idx++];
    const digestAlgNode = signerInfo.children[idx++];
    const digestAlgOid = decodeOid(digestAlgNode.children[0].value);
    const digestHashName = HASH_OIDS[digestAlgOid];
    if (!digestHashName) {
      return { ok: false, reason: "Unsupported CMS SignerInfo digestAlgorithm OID: " + digestAlgOid };
    }

    let signedAttrsNode = null;
    if (signerInfo.children[idx]?.tagByte === 0xa0) {
      signedAttrsNode = signerInfo.children[idx++];
    }
    const sigAlgNode = signerInfo.children[idx++];
    const sigNode = signerInfo.children[idx++];
    if (!sigAlgNode || !sigNode) {
      return { ok: false, reason: "SignerInfo missing signatureAlgorithm or signature" };
    }

    const sigAlgOid = decodeOid(sigAlgNode.children[0].value);
    const sigAlgInfo = SIG_ALG_OIDS[sigAlgOid];
    if (!sigAlgInfo) {
      return { ok: false, reason: "Unsupported CMS SignerInfo signatureAlgorithm OID: " + sigAlgOid };
    }
    const sigHashName = sigAlgInfo.hash || digestHashName;
    const sigBytes = extractOctetStringBytes(sigNode);

    const signerCert = matchSignerCert(sidNode, rootCertPool);
    if (!signerCert) {
      return { ok: false, reason: "Could not locate TSA signing certificate for SignerInfo" };
    }

    // 3. Verify signedAttrs (if present) and build exact bytes to verify
    let dataToVerify;
    if (signedAttrsNode) {
      let foundContentType = false;
      let foundMessageDigest = false;
      const expectedDigest = await digestBytes(digestHashName, eContentBytes);

      for (const attr of (signedAttrsNode.children || [])) {
        if (attr.tagByte !== 0x30 || !attr.children || attr.children.length < 2) continue;
        const aOid = decodeOid(attr.children[0].value);
        const aSet = attr.children[1];
        const firstVal = aSet?.children?.[0];
        if (!firstVal) continue;
        if (aOid === OID_CONTENT_TYPE && firstVal.tagByte === 0x06) {
          const valOid = decodeOid(firstVal.value);
          if (valOid !== OID_TST_INFO) {
            return { ok: false, reason: "CMS signedAttrs contentType mismatch: " + valOid };
          }
          foundContentType = true;
        } else if (aOid === OID_MESSAGE_DIGEST && firstVal.tagByte === 0x04) {
          const valBytes = extractOctetStringBytes(firstVal);
          if (!bytesEqual(valBytes, expectedDigest)) {
            return { ok: false, reason: "CMS signedAttrs messageDigest does not match TSTInfo hash" };
          }
          foundMessageDigest = true;
        }
      }
      if (!foundContentType || !foundMessageDigest) {
        return { ok: false, reason: "CMS signedAttrs missing required contentType or messageDigest attribute" };
      }
      // RFC 5652 §5.4: Replace IMPLICIT [0] tag (0xA0) with EXPLICIT SET OF tag (0x31)
      const rawAttrs = signedAttrsNode.raw;
      dataToVerify = new Uint8Array(rawAttrs.length);
      dataToVerify.set(rawAttrs);
      dataToVerify[0] = 0x31;
    } else {
      dataToVerify = eContentBytes;
    }

    // 4. Verify CMS signature with signerCert.spkiRaw
    let sigOk = false;
    if (sigAlgInfo.family === "ECDSA") {
      let hint = "ECDSA_P256";
      let compLen = 32;
      if (signerCert.spkiParamOid === "1.3.132.0.34") { hint = "ECDSA_P384"; compLen = 48; }
      else if (signerCert.spkiParamOid === "1.3.132.0.35") { hint = "ECDSA_P521"; compLen = 66; }
      const { key } = await importPublicKeySpki(signerCert.spkiRaw, hint);
      const p1363 = derEcdsaToP1363(sigBytes, compLen);
      sigOk = await crypto.subtle.verify({ name: "ECDSA", hash: sigHashName }, key, p1363, dataToVerify);
    } else if (sigAlgInfo.family === "RSA") {
      const key = await crypto.subtle.importKey("spki", signerCert.spkiRaw, { name: "RSASSA-PKCS1-v1_5", hash: sigHashName }, false, ["verify"]);
      sigOk = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, sigBytes, dataToVerify);
    }
    if (!sigOk) {
      return { ok: false, reason: "CMS SignerInfo cryptographic signature verification failed" };
    }

    // 5. Verify TSA certificate chain + EKU + validity at genTime
    const chainRes = await verifyTsaChain(signerCert, embeddedCerts, trustedRoot, tst.genTime);
    if (!chainRes.ok) {
      return { ok: false, unknownRoot: chainRes.unknownRoot, reason: chainRes.reason };
    }

    return {
      ok: true,
      genTime: tst.genTime,
      genTimeIso: tst.genTime.toISOString(),
      hashName: tst.hashName,
      tsaUri: chainRes.uri,
      chainLength: chainRes.chainLength,
    };
  } catch (e) {
    return { ok: false, reason: "RFC 3161 parse/verify error: " + e.message };
  }
}
