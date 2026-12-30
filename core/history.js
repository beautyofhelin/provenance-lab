// Fetches recent release history for an npm or PyPI package, cryptographically verifies
// each published provenance bundle (DSSE + Fulcio X.509 + Rekor Merkle + checkpoint + RFC 3161 TSA;
// tarball/wheel download skipped for speed), and maps chronological changes across release lines.

import { base64ToBytes, bytesToBase64, utf8ToBytes } from "./crypto-utils.js";
import { extractFulcioIdentity, parseX509Certificate, verifyFulcioChain } from "./x509.js";
import { verifyDsseSignature } from "./dsse.js";
import { verifyRekorEntry } from "./rekor.js";
import { verifyRfc3161Timestamp } from "./tsa.js";
import { loadTrustRoots } from "./trust-loader.js";
import { politeFetch, createRateLimiter, abortError } from "./net.js";

function encodeNpmName(name) {
  return name.startsWith("@") ? "@" + encodeURIComponent(name.slice(1)).replace(/%2F/gi, "%2F") : encodeURIComponent(name);
}

/**
 * Extracts a release line key (major.minor) so parallel maintenance lines
 * (e.g. 19.0.x, 19.1.x, 19.2.x, 19.3.x) are compared within their own line
 * rather than falsely flagging backports as regressions or repo changes.
 */
export function getReleaseLine(version) {
  const m = String(version || "").trim().match(/^v?(\d+)\.(\d+)/);
  return m ? m[1] + "." + m[2] + ".x" : "other";
}

async function verifyBundleLight(dsseEnvelope, certBytesList, tlogEntry, rfc3161B64, trustedRoot) {
  try {
    if (!certBytesList.length || !dsseEnvelope) return { verified: false, reason: "Missing certificate or DSSE envelope" };
    const leaf = parseX509Certificate(certBytesList[0]);
    const extras = certBytesList.slice(1).map((b) => parseX509Certificate(b));
    const dsseRes = await verifyDsseSignature(dsseEnvelope, leaf.spkiRaw);
    if (!dsseRes.ok) return { verified: false, reason: "DSSE: " + dsseRes.reason };
    const rekorRes = await verifyRekorEntry(tlogEntry, dsseEnvelope, trustedRoot);
    if (!rekorRes.ok) return { verified: false, reason: "Rekor: " + rekorRes.reason };
    let signingTime = rekorRes.integratedTime;
    if (!signingTime && rfc3161B64 && dsseEnvelope.signatures?.[0]?.sig) {
      const tsa = await verifyRfc3161Timestamp(rfc3161B64, base64ToBytes(dsseEnvelope.signatures[0].sig), trustedRoot);
      if (tsa.ok) signingTime = tsa.genTime;
    }
    if (!signingTime) return { verified: false, reason: "No verified signing timestamp" };
    const chainRes = await verifyFulcioChain(leaf, extras, trustedRoot, signingTime);
    if (!chainRes.ok) return { verified: false, reason: "X.509: " + chainRes.reason };
    return { verified: true, reason: null };
  } catch (e) {
    return { verified: false, reason: e.message };
  }
}

export async function fetchProvenanceHistory(ecosystem, name, maxReleases = 14, { signal } = {}) {
  const trust = await loadTrustRoots();
  if (signal?.aborted) throw abortError();
  if (ecosystem === "npm") return fetchNpmHistory(name, maxReleases, trust.trustedRoot, signal);
  if (ecosystem === "pypi") return fetchPypiHistory(name, maxReleases, trust.trustedRoot, signal);
  throw new Error("Unsupported ecosystem: " + ecosystem);
}

async function fetchNpmHistory(name, maxReleases, trustedRoot, signal) {
  const url = "https://registry.npmjs.org/" + encodeNpmName(name);
  const res = await politeFetch(url, { headers: { Accept: "application/json" }, ...(signal ? { signal } : {}) });
  if (!res.ok) throw new Error("Could not load npm release history (HTTP " + res.status + ")");
  const doc = await res.json();

  const times = doc.time || {};
  const versionsObj = doc.versions || {};
  const allVersions = Object.keys(versionsObj)
    .filter((v) => times[v])
    .sort((a, b) => new Date(times[b]).getTime() - new Date(times[a]).getTime());

  const stable = allVersions.filter((v) => !v.includes("-"));
  const recent = (stable.length >= 4 ? stable : allVersions).slice(0, maxReleases);
  const schedule = createRateLimiter(3, 100);

  const rows = await Promise.all(
    recent.map((v) =>
      schedule(async () => {
        const meta = versionsObj[v];
        const attestUrl = meta?.dist?.attestations?.url || null;
        const publishedAt = times[v] || null;
        let hasSlsa = false;
        let hasPublishAtt = false;
        let verified = null;
        let verifyError = null;
        let repo = null;
        let workflow = null;
        let issuer = null;

        if (attestUrl) {
          try {
            const aRes = await politeFetch(attestUrl, { headers: { Accept: "application/json" }, ...(signal ? { signal } : {}) });
            if (aRes.ok) {
              const aJson = await aRes.json();
              const list = aJson.attestations || [];
              hasPublishAtt = list.some((a) => a.predicateType?.includes("publish/v0.1"));
              const slsa = list.find((a) => a.predicateType?.includes("slsa.dev/provenance"));
              if (slsa?.bundle) {
                hasSlsa = true;
                const vm = slsa.bundle.verificationMaterial || {};
                let certBytesList = [];
                if (vm.certificate?.rawBytes) certBytesList = [base64ToBytes(vm.certificate.rawBytes)];
                else if (vm.x509CertificateChain?.certificates?.length) {
                  certBytesList = vm.x509CertificateChain.certificates.map((c) => base64ToBytes(c.rawBytes));
                }
                if (certBytesList.length > 0) {
                  const cert = parseX509Certificate(certBytesList[0]);
                  const id = extractFulcioIdentity(cert);
                  repo = id.repository;
                  workflow = id.workflowRef ? id.workflowRef.replace(/^https?:\/\/(?:github\.com|gitlab\.com)\//, "") : null;
                  issuer = id.issuer;

                  const rfcTs = vm.timestampVerificationData?.rfc3161Timestamps?.[0]?.signedTimestamp || null;
                  const vRes = await verifyBundleLight(
                    slsa.bundle.dsseEnvelope,
                    certBytesList,
                    vm.tlogEntries?.[0] || null,
                    rfcTs,
                    trustedRoot
                  );
                  verified = vRes.verified;
                  verifyError = vRes.reason;
                }
              }
            }
          } catch (e) {
            verifyError = e.message;
          }
        }

        return {
          version: v,
          line: getReleaseLine(v),
          publishedAt,
          hasProvenance: hasSlsa,
          verified,
          verifyError,
          hasPublishAtt,
          repo,
          workflow,
          issuer,
          deprecated: Boolean(meta?.deprecated),
        };
      })
    )
  );

  return analyzeHistory("npm", name, allVersions.length, rows);
}

async function fetchPypiHistory(name, maxReleases, trustedRoot, signal) {
  const url = "https://pypi.org/pypi/" + encodeURIComponent(name) + "/json";
  const res = await politeFetch(url, { headers: { Accept: "application/json" }, ...(signal ? { signal } : {}) });
  if (!res.ok) throw new Error("Could not load PyPI release history (HTTP " + res.status + ")");
  const doc = await res.json();

  const releases = doc.releases || {};
  const entries = [];
  for (const [ver, files] of Object.entries(releases)) {
    if (!Array.isArray(files) || files.length === 0) continue;
    const whl = files.find((f) => f.filename?.endsWith(".whl")) || files[0];
    entries.push({
      version: ver,
      filename: whl.filename,
      sha256: whl.digests?.sha256 || null,
      publishedAt: whl.upload_time_iso_8601 || null,
      yanked: Boolean(whl.yanked),
    });
  }
  entries.sort((a, b) => new Date(b.publishedAt || 0).getTime() - new Date(a.publishedAt || 0).getTime());
  const recent = entries.slice(0, maxReleases);
  const schedule = createRateLimiter(3, 100);

  const rows = await Promise.all(
    recent.map((item) =>
      schedule(async () => {
        const provUrl =
          "https://pypi.org/integrity/" +
          encodeURIComponent(name) + "/" +
          encodeURIComponent(item.version) + "/" +
          encodeURIComponent(item.filename) + "/provenance";

        let hasProv = false;
        let verified = null;
        let verifyError = null;
        let repo = null;
        let workflow = null;
        let issuer = null;
        try {
          const pRes = await politeFetch(provUrl, { headers: { Accept: "application/vnd.pypi.integrity.v1+json, application/json" }, ...(signal ? { signal } : {}) });
          if (pRes.ok) {
            const pJson = await pRes.json();
            const b0 = pJson.attestation_bundles?.[0];
            const a0 = b0?.attestations?.[0];
            if (a0?.verification_material?.certificate) {
              hasProv = true;
              const certBytes = base64ToBytes(a0.verification_material.certificate);
              const cert = parseX509Certificate(certBytes);
              const id = extractFulcioIdentity(cert);
              repo = id.repository || b0?.publisher?.repository || null;
              workflow = id.workflowRef ? id.workflowRef.replace(/^https?:\/\/(?:github\.com|gitlab\.com)\//, "") : (b0?.publisher?.workflow || null);
              issuer = id.issuer || b0?.publisher?.kind || null;

              const payloadObj = {
                _type: "https://in-toto.io/Statement/v1",
                subject: [{ name: item.filename, digest: { sha256: item.sha256 } }],
                predicateType: "https://docs.pypi.org/attestations/publish/v1",
                predicate: null,
              };
              const dsse = a0.envelope?.statement
                ? {
                    payloadType: "application/vnd.in-toto+json",
                    payload: a0.envelope.statement,
                    signatures: [{ sig: a0.envelope.signature }],
                  }
                : {
                    payloadType: "application/vnd.in-toto+json",
                    payload: bytesToBase64(utf8ToBytes(JSON.stringify(payloadObj))),
                    signatures: [{ sig: a0.envelope?.signature }],
                  };
              const tlog = a0.verification_material.transparency_entries?.[0] || null;
              const rfcTs = a0.verification_material.timestamp_verification_data?.rfc3161_timestamps?.[0]?.signed_timestamp || null;
              const vRes = await verifyBundleLight(dsse, [certBytes], tlog, rfcTs, trustedRoot);
              verified = vRes.verified;
              verifyError = vRes.reason;
            }
          }
        } catch (e) {
          verifyError = e.message;
        }

        return {
          version: item.version,
          line: getReleaseLine(item.version),
          publishedAt: item.publishedAt,
          hasProvenance: hasProv,
          verified,
          verifyError,
          hasPublishAtt: false,
          repo,
          workflow,
          issuer,
          yanked: item.yanked,
        };
      })
    )
  );

  return analyzeHistory("pypi", name, entries.length, rows);
}

/**
 * Chronologically analyzes release provenance (oldest -> newest) while respecting parallel release lines
 * (e.g. 19.0.x backports shipping alongside 19.2.x). Returned `rows` remain newest-first for display.
 */
export function analyzeHistory(ecosystem, name, totalReleases, inputRows) {
  // Clone and sort newest-first for display
  const rows = inputRows
    .map((r) => ({ ...r, line: r.line || getReleaseLine(r.version), changeNote: null }))
    .sort((a, b) => new Date(b.publishedAt || 0).getTime() - new Date(a.publishedAt || 0).getTime());

  // Walk chronologically (oldest -> newest) to detect true transitions
  const chrono = [...rows].reverse();
  const lastInLine = new Map(); // release line -> most recent prior release in that line
  let lastOverall = null;

  const repoTransitions = [];
  const workflowTransitions = [];
  let sawProvenanceDrop = null;

  for (const cur of chrono) {
    const prevSameLine = lastInLine.get(cur.line) || null;
    // Compare within the same release line when a predecessor exists; otherwise compare to prior release overall
    // (only when cur is a newer release line, not an older backport line shipped after a newer line).
    let prev = prevSameLine;
    if (!prev && lastOverall) {
      const curParts = cur.line.split(".").map(Number);
      const prevParts = lastOverall.line.split(".").map(Number);
      const isNewerLine =
        !Number.isNaN(curParts[0]) &&
        !Number.isNaN(prevParts[0]) &&
        (curParts[0] > prevParts[0] || (curParts[0] === prevParts[0] && curParts[1] > prevParts[1]));
      if (isNewerLine) prev = lastOverall;
    }

    if (prev) {
      const curWf = cur.workflow ? cur.workflow.split("@")[0] : null;
      const prevWf = prev.workflow ? prev.workflow.split("@")[0] : null;

      if (cur.hasProvenance && !prev.hasProvenance) {
        cur.changeNote = "Provenance added";
      } else if (!cur.hasProvenance && prev.hasProvenance) {
        cur.changeNote = "Provenance stopped (earlier release had it)";
        sawProvenanceDrop = { from: prev.version, to: cur.version, line: cur.line };
      } else if (cur.hasProvenance && prev.hasProvenance) {
        if (cur.repo && prev.repo && cur.repo !== prev.repo) {
          cur.changeNote = "Repo changed: " + prev.repo + " → " + cur.repo;
          repoTransitions.push({ from: prev.repo, to: cur.repo, atVersion: cur.version });
        } else if (curWf && prevWf && curWf !== prevWf) {
          cur.changeNote = "Workflow changed";
          workflowTransitions.push({ from: prevWf, to: curWf, atVersion: cur.version });
        }
      }
    }

    lastInLine.set(cur.line, cur);
    lastOverall = cur;
  }

  // Build chronological banners (oldest -> newest)
  const notices = [];
  const latest = rows[0];
  if (latest && !latest.hasProvenance && sawProvenanceDrop && sawProvenanceDrop.to === latest.version) {
    notices.push({
      kind: "dropped",
      text: "Earlier releases of " + name + " carried build provenance (e.g. " + sawProvenanceDrop.from + "), but " + latest.version + " does not. This is a neutral fact worth checking (for example, a manual release or CI change).",
    });
  } else if (latest && !latest.hasProvenance && rows.slice(1).some((r) => r.hasProvenance)) {
    notices.push({
      kind: "dropped",
      text: "Earlier releases of " + name + " carried build provenance, but " + latest.version + " does not. This is a neutral fact worth checking.",
    });
  }

  // Unique chronological repo chain (oldest -> newest)
  const repoSequence = [];
  for (const r of chrono) {
    if (r.hasProvenance && r.repo && repoSequence[repoSequence.length - 1] !== r.repo) {
      repoSequence.push(r.repo);
    }
  }
  const uniqueReposChrono = Array.from(new Set(repoSequence));
  if (repoTransitions.length > 0 && uniqueReposChrono.length > 1) {
    const first = repoTransitions[0];
    notices.push({
      kind: "changed_repo",
      text: "Source repository changed chronologically: " + uniqueReposChrono.join(" → ") + " (started at " + first.atVersion + ").",
    });
  }
  if (workflowTransitions.length > 0) {
    notices.push({
      kind: "changed_workflow",
      text: "Build workflow changed across releases (" + workflowTransitions.length + " transition" + (workflowTransitions.length > 1 ? "s" : "") + ", starting at " + workflowTransitions[0].atVersion + ").",
    });
  }

  const provRows = rows.filter((r) => r.hasProvenance);
  const verifiedRows = provRows.filter((r) => r.verified === true);

  return {
    ecosystem,
    name,
    totalReleases,
    checkedCount: rows.length,
    withProvenanceCount: provRows.length,
    verifiedCount: verifiedRows.length,
    verificationScope: "cryptographic_bundle_no_tarball",
    notices,
    rows,
  };
}
