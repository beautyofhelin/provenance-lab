// Loads bundled npm registry public keys and Sigstore TUF trusted root
// in both browser (fetch relative to module) and Node.js (fs.readFile).

let cachedTrust = null;

export async function loadTrustRoots() {
  if (cachedTrust) return cachedTrust;

  const npmUrl = new URL("../trust/npm-keys.json", import.meta.url);
  const sigstoreUrl = new URL("../trust/sigstore-trusted-root.json", import.meta.url);

  let npmKeys;
  let sigstoreBundle;

  if (typeof process !== "undefined" && process.versions?.node) {
    const { readFile } = await import("node:fs/promises");
    const [npmRaw, sigRaw] = await Promise.all([
      readFile(npmUrl, "utf8"),
      readFile(sigstoreUrl, "utf8"),
    ]);
    npmKeys = JSON.parse(npmRaw);
    sigstoreBundle = JSON.parse(sigRaw);
  } else {
    const [npmRes, sigRes] = await Promise.all([fetch(npmUrl), fetch(sigstoreUrl)]);
    if (!npmRes.ok) throw new Error("Failed to load bundled npm keys: HTTP " + npmRes.status);
    if (!sigRes.ok) throw new Error("Failed to load bundled Sigstore trusted root: HTTP " + sigRes.status);
    npmKeys = await npmRes.json();
    sigstoreBundle = await sigRes.json();
  }

  cachedTrust = {
    npmKeys,
    sigstore: sigstoreBundle,
    trustedRoot: sigstoreBundle.trustedRoot,
  };
  return cachedTrust;
}
