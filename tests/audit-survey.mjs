// Independent recount of web/data/survey-dataset.json + seeded 60-row live spot-check.
import fs from "node:fs";
import { politeFetch, createRateLimiter } from "../web/core/net.js";

const data = JSON.parse(fs.readFileSync("./web/data/survey-dataset.json", "utf8"));
const npmRows = (data.npm || []).map((r, i) => ({ ...r, ecosystem: "npm", rank: i + 1 }));
const pypiRows = (data.pypi || []).map((r, i) => ({ ...r, ecosystem: "pypi", rank: i + 1 }));

function countList(list) {
  return {
    total: list.length,
    published: list.filter((r) => r.attestationPublished).length,
    verified: list.filter((r) => r.cryptographicallyVerified).length,
    absent: list.filter((r) => !r.attestationPublished && !r.error).length,
    errors: list.filter((r) => Boolean(r.error)).length,
  };
}

const npmCount = countList(npmRows);
const pypiCount = countList(pypiRows);
console.log("=== INDEPENDENT DATASET RECOUNT ===");
console.log("npm :", JSON.stringify(npmCount), "| stored summary:", JSON.stringify({ total: data.summary.npm.total, published: data.summary.npm.published, verified: data.summary.npm.verified, absent: data.summary.npm.absent, errors: data.summary.npm.errors }));
console.log("pypi:", JSON.stringify(pypiCount), "| stored summary:", JSON.stringify({ total: data.summary.pypi.total, published: data.summary.pypi.published, verified: data.summary.pypi.verified, absent: data.summary.pypi.absent, errors: data.summary.pypi.errors }));

// Mulberry32 deterministic PRNG (seed = 20261230)
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function sampleSeeded(arr, k, rng) {
  const copy = [...arr];
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy.slice(0, k);
}

const rng = mulberry32(20261230);
const npmSample = sampleSeeded(npmRows, 35, rng);
const pypiSample = sampleSeeded(pypiRows, 25, rng);
const sample = [...npmSample, ...pypiSample];
const schedule = createRateLimiter(6, 60);

let matched = 0;
let statusMismatched = 0;
let fetchErrors = 0;
const diffs = [];

await Promise.all(
  sample.map((row) =>
    schedule(async () => {
      try {
        if (row.ecosystem === "npm") {
          const enc = row.name.startsWith("@")
            ? "@" + encodeURIComponent(row.name.slice(1)).replace(/%2F/gi, "%2F")
            : encodeURIComponent(row.name);
          const res = await politeFetch("https://registry.npmjs.org/" + enc + "/" + encodeURIComponent(row.version), {
            headers: { Accept: "application/json" },
          });
          if (!res.ok) { fetchErrors++; diffs.push({ pkg: "npm:" + row.name + "@" + row.version, err: "HTTP " + res.status }); return; }
          const meta = await res.json();
          const attUrl = meta?.dist?.attestations?.url || null;
          let hasSlsa = false;
          if (attUrl) {
            const aRes = await politeFetch(attUrl, { headers: { Accept: "application/json" } });
            if (aRes.ok) {
              const aJson = await aRes.json();
              hasSlsa = (aJson.attestations || []).some((a) => a.predicateType?.includes("slsa.dev/provenance"));
            }
          }
          if (hasSlsa === row.attestationPublished) matched++;
          else { statusMismatched++; diffs.push({ pkg: "npm:" + row.name + "@" + row.version, dataset: row.attestationPublished, live: hasSlsa }); }
        } else {
          const res = await politeFetch("https://pypi.org/pypi/" + encodeURIComponent(row.name) + "/" + encodeURIComponent(row.version) + "/json", {
            headers: { Accept: "application/json" },
          });
          if (!res.ok) { fetchErrors++; diffs.push({ pkg: "pypi:" + row.name + "@" + row.version, err: "HTTP " + res.status }); return; }
          const doc = await res.json();
          const urls = doc.urls || [];
          const file = urls.find((u) => u.filename?.endsWith(".whl")) || urls[0];
          let hasProv = false;
          if (file) {
            const pRes = await politeFetch(
              "https://pypi.org/integrity/" + encodeURIComponent(row.name) + "/" + encodeURIComponent(row.version) + "/" + encodeURIComponent(file.filename) + "/provenance",
              { headers: { Accept: "application/vnd.pypi.integrity.v1+json, application/json" } }
            );
            hasProv = pRes.ok;
          }
          if (hasProv === row.attestationPublished) matched++;
          else { statusMismatched++; diffs.push({ pkg: "pypi:" + row.name + "@" + row.version, dataset: row.attestationPublished, live: hasProv }); }
        }
      } catch (e) {
        fetchErrors++;
        diffs.push({ pkg: row.ecosystem + ":" + row.name, err: e.message });
      }
    })
  )
);

console.log("\n=== SEEDED 60-ROW LIVE SPOT-CHECK (seed=20261230: 35 npm + 25 PyPI) ===");
console.log("Matched:", matched + "/60 | Status mismatches:", statusMismatched, "| Fetch errors:", fetchErrors);
if (diffs.length) console.log("Diffs:", diffs);
