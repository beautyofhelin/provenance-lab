// X.509 v3 certificate parser, Fulcio extension extractor, and chain verifier.
import {
  parseDer,
  decodeOid,
  decodeBitString,
  decodeDerString,
  decodeDerTime,
  derEcdsaToP1363,
} from "./asn1.js";
import { bytesEqual, bytesToHex, bytesToUtf8, importPublicKeySpki, sha256 } from "./crypto-utils.js";

const OID_NAMES = {
  "2.5.4.3": "CN",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "2.5.4.6": "C",
};

const SIG_ALG_OIDS = {
  "1.2.840.10045.4.3.2": { family: "ECDSA", hash: "SHA-256", curve: "P-256", compLen: 32 },
  "1.2.840.10045.4.3.3": { family: "ECDSA", hash: "SHA-384", curve: "P-384", compLen: 48 },
  "1.2.840.10045.4.3.4": { family: "ECDSA", hash: "SHA-512", curve: "P-521", compLen: 66 },
  "1.3.101.112": { family: "Ed25519" },
  "1.2.840.113549.1.1.11": { family: "RSA", hash: "SHA-256" },
  "1.2.840.113549.1.1.12": { family: "RSA", hash: "SHA-384" },
  "1.2.840.113549.1.1.13": { family: "RSA", hash: "SHA-512" },
};

// Fulcio OID registry (https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md)
const FULCIO_V1_RAW_OIDS = {
  "1.3.6.1.4.1.57264.1.1": "oidcIssuer",
  "1.3.6.1.4.1.57264.1.2": "githubWorkflowTrigger",
  "1.3.6.1.4.1.57264.1.3": "githubWorkflowSha",
  "1.3.6.1.4.1.57264.1.4": "githubWorkflowName",
  "1.3.6.1.4.1.57264.1.5": "githubWorkflowRepository",
  "1.3.6.1.4.1.57264.1.6": "githubWorkflowRef",
};

const FULCIO_V2_DER_OIDS = {
  "1.3.6.1.4.1.57264.1.8": "oidcIssuerV2",
  "1.3.6.1.4.1.57264.1.9": "buildSignerUri",
  "1.3.6.1.4.1.57264.1.10": "buildSignerDigest",
  "1.3.6.1.4.1.57264.1.11": "runnerEnvironment",
  "1.3.6.1.4.1.57264.1.12": "sourceRepositoryUri",
  "1.3.6.1.4.1.57264.1.13": "sourceRepositoryDigest",
  "1.3.6.1.4.1.57264.1.14": "sourceRepositoryRef",
  "1.3.6.1.4.1.57264.1.15": "sourceRepositoryIdentifier",
  "1.3.6.1.4.1.57264.1.16": "sourceRepositoryOwnerUri",
  "1.3.6.1.4.1.57264.1.17": "sourceRepositoryOwnerIdentifier",
  "1.3.6.1.4.1.57264.1.18": "buildConfigUri",
  "1.3.6.1.4.1.57264.1.19": "buildConfigDigest",
  "1.3.6.1.4.1.57264.1.20": "buildTrigger",
  "1.3.6.1.4.1.57264.1.21": "runInvocationUri",
  "1.3.6.1.4.1.57264.1.22": "sourceRepositoryVisibilityAtSigning",
};

function parseName(nameNode) {
  const parts = [];
  if (!nameNode.children) return { text: "", raw: nameNode.raw };
  for (const rdn of nameNode.children) {
    for (const atv of rdn.children || []) {
      if (!atv.children || atv.children.length < 2) continue;
      const oid = decodeOid(atv.children[0].value);
      const label = OID_NAMES[oid] || oid;
      const val = decodeDerString(atv.children[1]);
      parts.push(label + "=" + val);
    }
  }
  return { text: parts.join(", "), raw: nameNode.raw };
}

function parseSan(extValueBytes) {
  const seq = parseDer(extValueBytes);
  const uris = [];
  const emails = [];
  const dns = [];
  for (const gn of seq.children || []) {
    // context-specific primitive tags in GeneralName
    if (gn.tagClass === 2 && gn.tagNumber === 6) {
      uris.push(bytesToUtf8(gn.value));
    } else if (gn.tagClass === 2 && gn.tagNumber === 1) {
      emails.push(bytesToUtf8(gn.value));
    } else if (gn.tagClass === 2 && gn.tagNumber === 2) {
      dns.push(bytesToUtf8(gn.value));
    }
  }
  return { uris, emails, dns };
}

function parseBasicConstraints(extValueBytes) {
  const seq = parseDer(extValueBytes);
  let isCA = false;
  let pathLen = null;
  for (const child of seq.children || []) {
    if (child.tagByte === 0x01 && child.value.length === 1) {
      isCA = child.value[0] !== 0;
    } else if (child.tagByte === 0x02) {
      pathLen = child.value[child.value.length - 1];
    }
  }
  return { isCA, pathLen };
}

function parseEku(extValueBytes) {
  const seq = parseDer(extValueBytes);
  return (seq.children || []).map((c) => decodeOid(c.value));
}

export function parseX509Certificate(derBytes) {
  const root = parseDer(derBytes);
  if (root.tagByte !== 0x30 || !root.children || root.children.length < 3) {
    throw new Error("X.509: invalid certificate outer SEQUENCE");
  }
  const [tbsNode, sigAlgNode, sigValNode] = root.children;
  if (tbsNode.tagByte !== 0x30 || !tbsNode.children) {
    throw new Error("X.509: invalid tbsCertificate");
  }

  let idx = 0;
  let version = 1;
  if (tbsNode.children[idx]?.tagClass === 2 && tbsNode.children[idx]?.tagNumber === 0) {
    const vInt = tbsNode.children[idx].children?.[0];
    version = vInt ? vInt.value[vInt.value.length - 1] + 1 : 3;
    idx++;
  }

  const serialNode = tbsNode.children[idx++];
  const tbsSigAlgNode = tbsNode.children[idx++];
  const issuerNode = tbsNode.children[idx++];
  const validityNode = tbsNode.children[idx++];
  const subjectNode = tbsNode.children[idx++];
  const spkiNode = tbsNode.children[idx++];

  if (!validityNode?.children || validityNode.children.length < 2) {
    throw new Error("X.509: missing validity dates");
  }

  const notBefore = decodeDerTime(validityNode.children[0]);
  const notAfter = decodeDerTime(validityNode.children[1]);
  const issuer = parseName(issuerNode);
  const subject = parseName(subjectNode);
  const sigAlgOid = decodeOid(sigAlgNode.children[0].value);
  const tbsSigAlgOid = decodeOid(tbsSigAlgNode.children[0].value);
  const signature = decodeBitString(sigValNode).bytes;

  // Parse SPKI algorithm OID
  const spkiAlgOid = spkiNode?.children?.[0]?.children?.[0]
    ? decodeOid(spkiNode.children[0].children[0].value)
    : null;
  const spkiParamOid = spkiNode?.children?.[0]?.children?.[1]?.tagByte === 0x06
    ? decodeOid(spkiNode.children[0].children[1].value)
    : null;

  const extensions = {};
  const fulcio = {};
  let san = { uris: [], emails: [], dns: [] };
  let basicConstraints = { isCA: false, pathLen: null };
  let eku = [];

  for (let i = idx; i < tbsNode.children.length; i++) {
    const child = tbsNode.children[i];
    if (child.tagClass === 2 && child.tagNumber === 3 && child.children?.[0]?.children) {
      for (const ext of child.children[0].children) {
        if (!ext.children || ext.children.length < 2) continue;
        const oid = decodeOid(ext.children[0].value);
        const valNode = ext.children[ext.children.length - 1];
        const extBytes = valNode.value;
        extensions[oid] = extBytes;

        if (oid === "2.5.29.17") {
          try { san = parseSan(extBytes); } catch { /* ignore malformed SAN */ }
        } else if (oid === "2.5.29.19") {
          try { basicConstraints = parseBasicConstraints(extBytes); } catch { /* ignore */ }
        } else if (oid === "2.5.29.37") {
          try { eku = parseEku(extBytes); } catch { /* ignore */ }
        } else if (FULCIO_V1_RAW_OIDS[oid]) {
          fulcio[FULCIO_V1_RAW_OIDS[oid]] = bytesToUtf8(extBytes);
        } else if (FULCIO_V2_DER_OIDS[oid]) {
          try {
            const inner = parseDer(extBytes);
            fulcio[FULCIO_V2_DER_OIDS[oid]] = decodeDerString(inner);
          } catch {
            fulcio[FULCIO_V2_DER_OIDS[oid]] = bytesToUtf8(extBytes);
          }
        }
      }
    }
  }

  return {
    raw: derBytes,
    version,
    serialHex: bytesToHex(serialNode.value),
    tbsRaw: tbsNode.raw,
    sigAlgOid,
    tbsSigAlgOid,
    signature,
    issuer,
    subject,
    notBefore,
    notAfter,
    spkiRaw: spkiNode.raw,
    spkiAlgOid,
    spkiParamOid,
    san,
    basicConstraints,
    eku,
    fulcio,
    extensions,
  };
}

export async function getCertFingerprintSha256(cert) {
  return bytesToHex(await sha256(cert.raw));
}

export function extractFulcioIdentity(cert) {
  const f = cert.fulcio || {};
  const issuer = f.oidcIssuerV2 || f.oidcIssuer || null;
  const sanUri = cert.san?.uris?.[0] || null;
  const sanEmail = cert.san?.emails?.[0] || null;
  const repository = f.sourceRepositoryUri
    ? f.sourceRepositoryUri.replace(/^https?:\/\/(?:github\.com|gitlab\.com)\//, "")
    : f.githubWorkflowRepository || null;
  const repositoryUri = f.sourceRepositoryUri || (f.githubWorkflowRepository ? "https://github.com/" + f.githubWorkflowRepository : null);
  const commit = f.sourceRepositoryDigest || f.githubWorkflowSha || null;
  const workflowRef = f.buildSignerUri || sanUri || null;
  const workflowName = f.githubWorkflowName || null;
  const ref = f.sourceRepositoryRef || f.githubWorkflowRef || null;
  const trigger = f.buildTrigger || f.githubWorkflowTrigger || null;
  const runnerEnvironment = f.runnerEnvironment || null;
  const runInvocationUri = f.runInvocationUri || null;
  const visibility = f.sourceRepositoryVisibilityAtSigning || null;

  return {
    issuer,
    sanUri,
    sanEmail,
    repository,
    repositoryUri,
    commit,
    workflowRef,
    workflowName,
    ref,
    trigger,
    runnerEnvironment,
    runInvocationUri,
    visibility,
    rawExtensions: f,
  };
}

export async function verifyCertSignedBy(childCert, parentCert) {
  if (childCert.sigAlgOid !== childCert.tbsSigAlgOid) {
    return { ok: false, reason: "Certificate outer and TBS signature algorithms do not match" };
  }
  const algInfo = SIG_ALG_OIDS[childCert.sigAlgOid];
  if (!algInfo) {
    return { ok: false, reason: "Unsupported certificate signature OID: " + childCert.sigAlgOid };
  }

  let hint = null;
  let compLen = algInfo.compLen || 32;
  if (algInfo.family === "ECDSA") {
    if (parentCert.spkiParamOid === "1.3.132.0.34") { hint = "ECDSA_P384"; compLen = 48; }
    else if (parentCert.spkiParamOid === "1.2.840.10045.3.1.7") { hint = "ECDSA_P256"; compLen = 32; }
    else { hint = algInfo.curve === "P-384" ? "ECDSA_P384" : "ECDSA_P256"; }
  }
  else if (algInfo.family === "Ed25519") hint = "ED25519";
  else if (algInfo.family === "RSA") hint = "RSA";

  const { key } = await importPublicKeySpki(parentCert.spkiRaw, hint);

  let ok = false;
  if (algInfo.family === "ECDSA") {
    const rawSig = derEcdsaToP1363(childCert.signature, compLen);
    ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: algInfo.hash },
      key,
      rawSig,
      childCert.tbsRaw
    );
  } else if (algInfo.family === "Ed25519") {
    ok = await crypto.subtle.verify({ name: "Ed25519" }, key, childCert.signature, childCert.tbsRaw);
  } else if (algInfo.family === "RSA") {
    ok = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, childCert.signature, childCert.tbsRaw);
  }

  return ok
    ? { ok: true }
    : { ok: false, reason: "Cryptographic signature verification failed between child and parent certificate" };
}

// Verify leaf certificate chain against Sigstore trusted_root.json CAs at signingTime (Date)
export async function verifyFulcioChain(leafCert, extraIntermediates, trustedRoot, signingTime) {
  const details = [];

  // 1. Check leaf EKU includes codeSigning (1.3.6.1.5.5.7.3.3)
  const hasCodeSigning = leafCert.eku.includes("1.3.6.1.5.5.7.3.3");
  if (!hasCodeSigning) {
    return {
      ok: false,
      reason: "Leaf certificate is missing Code Signing EKU (1.3.6.1.5.5.7.3.3)",
      chain: [],
    };
  }
  if (leafCert.basicConstraints.isCA) {
    return {
      ok: false,
      reason: "Leaf certificate must not have CA basic constraint",
      chain: [],
    };
  }

  // 2. Check leaf validity window at signing time
  if (!signingTime || Number.isNaN(signingTime.getTime())) {
    return {
      ok: false,
      reason: "Missing valid signing timestamp to check short-lived Fulcio certificate validity",
      chain: [],
    };
  }
  if (signingTime < leafCert.notBefore || signingTime > leafCert.notAfter) {
    return {
      ok: false,
      reason:
        "Signing time (" +
        signingTime.toISOString() +
        ") is outside leaf certificate validity window (" +
        leafCert.notBefore.toISOString() +
        " to " +
        leafCert.notAfter.toISOString() +
        ")",
      chain: [],
    };
  }

  // 3. Try each Fulcio CA chain in trustedRoot
  const cas = trustedRoot?.certificateAuthorities || [];
  let lastReason = "No trusted Fulcio CA chain matched leaf certificate issuer";

  for (const ca of cas) {
    // Check CA validity window if present
    if (ca.validFor?.start && signingTime < new Date(ca.validFor.start)) continue;
    if (ca.validFor?.end && signingTime > new Date(ca.validFor.end)) continue;

    const rawCerts = ca.certChain?.certificates || [];
    if (rawCerts.length === 0) continue;

    const caCerts = rawCerts.map((c) => {
      const bin = atob(c.rawBytes);
      const arr = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
      return parseX509Certificate(arr);
    });

    // Combine any extra intermediates + CA certs (typically [intermediate, root] or [root])
    const pool = [...(extraIntermediates || []), ...caCerts];
    const rootCert = caCerts[caCerts.length - 1];

    // Build path from leaf up to rootCert
    const chain = [leafCert];
    let current = leafCert;
    let reachedRoot = false;
    const visited = new Set([bytesToHex(leafCert.raw.subarray(0, 32))]);

    for (let depth = 0; depth < 5; depth++) {
      // Find candidate parent whose subject equals current.issuer
      const candidates = pool.filter((p) => bytesEqual(p.subject.raw, current.issuer.raw));
      let matchedParent = null;

      for (const parent of candidates) {
        if (!parent.basicConstraints.isCA) continue;
        if (signingTime < parent.notBefore || signingTime > parent.notAfter) {
          lastReason = "CA certificate expired or not yet valid at signing time";
          continue;
        }
        const sigRes = await verifyCertSignedBy(current, parent);
        if (sigRes.ok) {
          matchedParent = parent;
          break;
        } else {
          lastReason = sigRes.reason;
        }
      }

      if (!matchedParent) break;
      const key = bytesToHex(matchedParent.raw.subarray(0, 32));
      if (visited.has(key)) break;
      visited.add(key);
      chain.push(matchedParent);
      current = matchedParent;

      if (bytesEqual(current.raw, rootCert.raw)) {
        // Also verify root self-signature
        const selfSig = await verifyCertSignedBy(rootCert, rootCert);
        if (selfSig.ok) {
          reachedRoot = true;
        } else {
          lastReason = "Trusted root self-signature failed";
        }
        break;
      }
    }

    if (reachedRoot) {
      for (const c of chain) {
        details.push({
          subject: c.subject.text || "(Fulcio leaf)",
          issuer: c.issuer.text,
          notBefore: c.notBefore.toISOString(),
          notAfter: c.notAfter.toISOString(),
          isCA: c.basicConstraints.isCA,
          serialHex: c.serialHex,
        });
      }
      return {
        ok: true,
        caUri: ca.uri,
        chain: details,
        leafValiditySeconds: Math.round((leafCert.notAfter - leafCert.notBefore) / 1000),
      };
    }
  }

  const unknownRoot = lastReason.startsWith("No trusted Fulcio CA chain matched");
  return { ok: false, unknownRoot, reason: lastReason, chain: [] };
}
