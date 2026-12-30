// Pure WebCrypto + byte helpers shared by browser and Node.js CLI.
// No external runtime dependencies.

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

export function utf8ToBytes(str) {
  return textEncoder.encode(str);
}

export function bytesToUtf8(bytes) {
  return textDecoder.decode(bytes);
}

export function base64ToBytes(b64) {
  const clean = b64.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToBase64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function flipOneByte(bytes, index = Math.floor(bytes.length / 2)) {
  const copy = new Uint8Array(bytes);
  if (copy.length === 0) return copy;
  const idx = Math.max(0, Math.min(copy.length - 1, index));
  copy[idx] ^= 0x01;
  return copy;
}

export async function sha256(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

export async function sha512(bytes) {
  const buf = await crypto.subtle.digest("SHA-512", bytes);
  return new Uint8Array(buf);
}

export async function sha384(bytes) {
  const buf = await crypto.subtle.digest("SHA-384", bytes);
  return new Uint8Array(buf);
}

// RFC 8785 canonical JSON for simple objects (Rekor SET payload)
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

// Parse SPKI key algorithm OID to import into WebCrypto
export async function importPublicKeySpki(spkiBytes, algorithmHint = null) {
  // Try exact hint first if provided
  const attempts = [];
  if (algorithmHint === "ED25519" || algorithmHint === "PKIX_ED25519") {
    attempts.push({ name: "Ed25519" });
  } else if (algorithmHint === "ECDSA_P384" || algorithmHint === "PKIX_ECDSA_P384_SHA_384") {
    attempts.push({ name: "ECDSA", namedCurve: "P-384" });
  } else if (algorithmHint === "ECDSA_P256" || algorithmHint === "PKIX_ECDSA_P256_SHA_256") {
    attempts.push({ name: "ECDSA", namedCurve: "P-256" });
  } else if (algorithmHint === "RSA") {
    attempts.push({ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" });
  }

  // Fallback sequence covering Sigstore & npm keys
  attempts.push(
    { name: "ECDSA", namedCurve: "P-256" },
    { name: "ECDSA", namedCurve: "P-384" },
    { name: "Ed25519" },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }
  );

  let lastErr = null;
  for (const alg of attempts) {
    try {
      const key = await crypto.subtle.importKey("spki", spkiBytes, alg, false, ["verify"]);
      return { key, alg };
    } catch (e) {
      lastErr = e;
    }
  }
  throw new Error("Unsupported public key SPKI format: " + (lastErr?.message || String(lastErr)));
}

export function formatShortHex(hex, head = 12, tail = 8) {
  if (!hex || hex.length <= head + tail + 3) return hex || "";
  return hex.slice(0, head) + "…" + hex.slice(-tail);
}

export function formatBytes(n) {
  if (typeof n !== "number" || !Number.isFinite(n)) return "unknown";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(2) + " MB";
}

export function extractHexWindow(bytes, centerIdx, radius = 8) {
  if (!bytes || bytes.length === 0) return null;
  const start = Math.max(0, centerIdx - radius);
  const end = Math.min(bytes.length, centerIdx + radius);
  const slice = [];
  for (let i = start; i < end; i++) {
    slice.push({
      offset: i,
      hex: bytes[i].toString(16).padStart(2, "0"),
      isTarget: i === centerIdx,
    });
  }
  return { start, end, centerIdx, bytes: slice };
}
