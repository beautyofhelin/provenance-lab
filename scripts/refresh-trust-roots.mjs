#!/usr/bin/env node
// Refreshes bundled npm registry public keys and Sigstore TUF trusted_root.json
// with the current UTC fetch timestamp.

import { writeFile } from "node:fs/promises";

const now = new Date().toISOString();

console.log("Fetching npm registry keys...");
const npmRes = await fetch("https://registry.npmjs.org/-/npm/v1/keys");
if (!npmRes.ok) throw new Error("npm keys HTTP " + npmRes.status);
const npmJson = await npmRes.json();
await writeFile(
  new URL("../web/trust/npm-keys.json", import.meta.url),
  JSON.stringify({
    fetchedAt: now,
    source: "https://registry.npmjs.org/-/npm/v1/keys",
    note: "Saved locally because registry.npmjs.org/-/npm/v1/keys does not send Access-Control-Allow-Origin headers for browser fetch.",
    ...npmJson,
  }, null, 2) + "\n"
);

console.log("Fetching Sigstore TUF trusted_root.json...");
const ts = await (await fetch("https://tuf-repo-cdn.sigstore.dev/timestamp.json")).json();
const snapVer = ts.signed.meta["snapshot.json"].version;
const snap = await (await fetch("https://tuf-repo-cdn.sigstore.dev/" + snapVer + ".snapshot.json")).json();
const targetsVer = snap.signed.meta["targets.json"].version;
const targets = await (await fetch("https://tuf-repo-cdn.sigstore.dev/" + targetsVer + ".targets.json")).json();
const sha256 = targets.signed.targets["trusted_root.json"].hashes.sha256;
const trUrl = "https://tuf-repo-cdn.sigstore.dev/targets/" + sha256 + ".trusted_root.json";
const tr = await (await fetch(trUrl)).json();

await writeFile(
  new URL("../web/trust/sigstore-trusted-root.json", import.meta.url),
  JSON.stringify({
    fetchedAt: now,
    source: trUrl,
    tufSha256: sha256,
    tufTargetsVersion: targetsVer,
    trustedRoot: tr,
  }, null, 2) + "\n"
);

console.log("Updated web/trust/npm-keys.json and web/trust/sigstore-trusted-root.json at " + now);
