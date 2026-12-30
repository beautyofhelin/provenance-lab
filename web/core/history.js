// Fetches recent release history for an npm or PyPI package and maps:
// - Which versions published provenance vs did not
// - Changes in source repository, workflow, or publishing method
// - Neutral notice when earlier releases carried provenance but a newer one does not

import { base64ToBytes } from "./crypto-utils.js";
import { extractFulcioIdentity, parseX509Certificate } from "./x509.js";

function encodeNpmName(name) {
  return name.startsWith("@") ? "@" + encodeURIComponent(name.slice(1)).replace(/%2F/gi, "%2F") : encodeURIComponent(name);
}

export async function fetchProvenanceHistory(ecosystem, name, maxReleases = 14) {
  if (ecosystem === "npm") return fetchNpmHistory(name, maxReleases);
  if (ecosystem === "pypi") return fetchPypiHistory(name, maxReleases);
  throw new Error("Unsupported ecosystem: " + ecosystem);
}

async function fetchNpmHistory(name, maxReleases) {
  const url = "https://registry.npmjs.org/" + encodeNpmName(name);
  const res = await fetch(url, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error("Could not load npm release history (HTTP " + res.status + ")");
  const doc = await res.json();

  const times = doc.time || {};
  const versionsObj = doc.versions || {};
  const allVersions = Object.keys(versionsObj)
    .filter((v) => times[v])
    .sort((a, b) => new Date(times[b]).getTime() - new Date(times[a]).getTime());

  const stable = allVersions.filter((v) => !v.includes("-"));
  const recent = (stable.length >= 4 ? stable : allVersions).slice(0, maxReleases);
  const rows = [];

  // Fetch SLSA cert identity for recent versions that have attestations (concurrency 4)
  let nextIdx = 0;
  const worker = async () => {
    while (true) {
      const i = nextIdx++;
      if (i >= recent.length) break;
      const v = recent[i];
      const meta = versionsObj[v];
      const attestUrl = meta?.dist?.attestations?.url || null;
      const publishedAt = times[v] || null;
      let hasSlsa = false;
      let hasPublishAtt = false;
      let repo = null;
      let workflow = null;
      let issuer = null;

      if (attestUrl) {
        try {
          const aRes = await fetch(attestUrl, { headers: { Accept: "application/json" } });
          if (aRes.ok) {
            const aJson = await aRes.json();
            const list = aJson.attestations || [];
            hasPublishAtt = list.some((a) => a.predicateType?.includes("publish/v0.1"));
            const slsa = list.find((a) => a.predicateType?.includes("slsa.dev/provenance"));
            if (slsa?.bundle) {
              hasSlsa = true;
              const vm = slsa.bundle.verificationMaterial || {};
              const certB64 = vm.certificate?.rawBytes || vm.x509CertificateChain?.certificates?.[0]?.rawBytes;
              if (certB64) {
                const cert = parseX509Certificate(base64ToBytes(certB64));
                const id = extractFulcioIdentity(cert);
                repo = id.repository;
                workflow = id.workflowRef ? id.workflowRef.replace(/^https?:\/\/(?:github\.com|gitlab\.com)\//, "") : null;
                issuer = id.issuer;
              }
            }
          }
        } catch { /* ignore individual fetch hiccup */ }
      }

      rows[i] = {
        version: v,
        publishedAt,
        hasProvenance: hasSlsa,
        hasPublishAtt,
        repo,
        workflow,
        issuer,
        deprecated: Boolean(meta?.deprecated),
      };
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);

  return analyzeHistory("npm", name, allVersions.length, rows);
}

async function fetchPypiHistory(name, maxReleases) {
  const url = "https://pypi.org/pypi/" + encodeURIComponent(name) + "/json";
  const res = await fetch(url, { headers: { Accept: "application/json" } });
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
      publishedAt: whl.upload_time_iso_8601 || null,
      yanked: Boolean(whl.yanked),
    });
  }
  entries.sort((a, b) => new Date(b.publishedAt || 0).getTime() - new Date(a.publishedAt || 0).getTime());
  const recent = entries.slice(0, maxReleases);
  const rows = [];

  let nextIdx = 0;
  const worker = async () => {
    while (true) {
      const i = nextIdx++;
      if (i >= recent.length) break;
      const item = recent[i];
      const provUrl =
        "https://pypi.org/integrity/" +
        encodeURIComponent(name) + "/" +
        encodeURIComponent(item.version) + "/" +
        encodeURIComponent(item.filename) + "/provenance";

      let hasProv = false;
      let repo = null;
      let workflow = null;
      let issuer = null;
      try {
        const pRes = await fetch(provUrl, { headers: { Accept: "application/vnd.pypi.integrity.v1+json, application/json" } });
        if (pRes.ok) {
          const pJson = await pRes.json();
          const b0 = pJson.attestation_bundles?.[0];
          const a0 = b0?.attestations?.[0];
          if (a0?.verification_material?.certificate) {
            hasProv = true;
            const cert = parseX509Certificate(base64ToBytes(a0.verification_material.certificate));
            const id = extractFulcioIdentity(cert);
            repo = id.repository || b0?.publisher?.repository || null;
            workflow = id.workflowRef ? id.workflowRef.replace(/^https?:\/\/(?:github\.com|gitlab\.com)\//, "") : (b0?.publisher?.workflow || null);
            issuer = id.issuer || b0?.publisher?.kind || null;
          }
        }
      } catch { /* ignore */ }

      rows[i] = {
        version: item.version,
        publishedAt: item.publishedAt,
        hasProvenance: hasProv,
        hasPublishAtt: false,
        repo,
        workflow,
        issuer,
        yanked: item.yanked,
      };
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);

  return analyzeHistory("pypi", name, entries.length, rows);
}

function analyzeHistory(ecosystem, name, totalReleases, rows) {
  // rows are newest-first
  const notices = [];
  const latest = rows[0];
  const hadEarlierProvenance = rows.slice(1).some((r) => r.hasProvenance);

  if (latest && !latest.hasProvenance && hadEarlierProvenance) {
    notices.push({
      kind: "dropped",
      text: "Earlier releases of " + name + " carried build provenance, but " + latest.version + " does not. This is a neutral fact worth checking (for example, a manual release or CI change).",
    });
  }

  // Detect repo or workflow changes between consecutive provenanced releases
  const provRows = rows.filter((r) => r.hasProvenance);
  const repos = new Set(provRows.map((r) => r.repo).filter(Boolean));
  const workflows = new Set(provRows.map((r) => (r.workflow || "").split("@")[0]).filter(Boolean));

  if (repos.size > 1) {
    notices.push({
      kind: "changed_repo",
      text: "Source repository changed across recent releases: " + Array.from(repos).join(" → "),
    });
  }
  if (workflows.size > 1) {
    notices.push({
      kind: "changed_workflow",
      text: "Build workflow file changed across recent releases (" + workflows.size + " different workflows observed).",
    });
  }

  // Tag per-row transitions (comparing each row to the immediately older row i+1)
  for (let i = 0; i < rows.length; i++) {
    const cur = rows[i];
    const prev = rows[i + 1];
    cur.changeNote = null;
    if (!prev) continue;
    if (cur.hasProvenance && !prev.hasProvenance) cur.changeNote = "Provenance added";
    else if (!cur.hasProvenance && prev.hasProvenance) cur.changeNote = "No provenance (earlier release had it)";
    else if (cur.hasProvenance && prev.hasProvenance) {
      if (cur.repo && prev.repo && cur.repo !== prev.repo) cur.changeNote = "Repository changed";
      else if (cur.workflow && prev.workflow && cur.workflow.split("@")[0] !== prev.workflow.split("@")[0]) {
        cur.changeNote = "Workflow changed";
      }
    }
  }

  return {
    ecosystem,
    name,
    totalReleases,
    checkedCount: rows.length,
    withProvenanceCount: provRows.length,
    notices,
    rows,
  };
}
