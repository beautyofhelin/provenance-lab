// DSSE (Dead Simple Signing Envelope) PAE construction and signature verification.
// Spec: https://github.com/secure-systems-lab/dsse/blob/master/protocol.md

import { derEcdsaToP1363 } from "./asn1.js";
import { base64ToBytes, concatBytes, importPublicKeySpki, utf8ToBytes } from "./crypto-utils.js";

export function buildDssePae(payloadType, payloadBytes) {
  const typeBytes = utf8ToBytes(payloadType);
  const prefix = utf8ToBytes("DSSEv1 " + typeBytes.length + " ");
  const mid = utf8ToBytes(" " + payloadBytes.length + " ");
  return concatBytes(prefix, typeBytes, mid, payloadBytes);
}

export async function verifyDsseSignature(envelope, spkiBytes, keyHint = null) {
  if (!envelope || typeof envelope.payloadType !== "string" || typeof envelope.payload !== "string") {
    return { ok: false, reason: "Malformed DSSE envelope: missing payloadType or payload" };
  }
  const sigs = envelope.signatures || [];
  if (sigs.length === 0) {
    return { ok: false, reason: "DSSE envelope contains no signatures" };
  }

  const payloadBytes = base64ToBytes(envelope.payload);
  const paeBytes = buildDssePae(envelope.payloadType, payloadBytes);
  const { key, alg } = await importPublicKeySpki(spkiBytes, keyHint);

  for (let i = 0; i < sigs.length; i++) {
    const sigEntry = sigs[i];
    if (!sigEntry?.sig) continue;
    const sigBytes = base64ToBytes(sigEntry.sig);

    try {
      let ok = false;
      if (alg.name === "ECDSA") {
        const compLen = alg.namedCurve === "P-384" ? 48 : 32;
        const hash = alg.namedCurve === "P-384" ? "SHA-384" : "SHA-256";
        const rawSig = sigBytes.length === compLen * 2 ? sigBytes : derEcdsaToP1363(sigBytes, compLen);
        ok = await crypto.subtle.verify({ name: "ECDSA", hash }, key, rawSig, paeBytes);
      } else if (alg.name === "Ed25519") {
        ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, paeBytes);
      } else if (alg.name === "RSASSA-PKCS1-v1_5") {
        ok = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, sigBytes, paeBytes);
      }

      if (ok) {
        return {
          ok: true,
          signatureIndex: i,
          keyid: sigEntry.keyid || null,
          algorithm: alg.namedCurve ? alg.name + " " + alg.namedCurve : alg.name,
          paeLength: paeBytes.length,
          payloadBytes,
          sigBytes,
        };
      }
    } catch {
      // Try next signature if multiple exist
    }
  }

  return {
    ok: false,
    reason: "DSSE signature did not verify against the expected public key over the PAE",
    paeLength: paeBytes.length,
    payloadBytes,
  };
}
