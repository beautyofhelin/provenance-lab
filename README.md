# Provenance Lab

See where any **npm** or **PyPI** package file was actually built — verified cryptographically right in your browser, with zero runtime dependencies and no backend.

Open a package and get a plain-English answer (*"This file was built from commit `61aa00df82` of `react/react` by `runtime_release_from_ci.yml` on Oct 14, 2026"*), a unified 1-to-7 Proof Thread from source code to downloaded bytes, a **"Change one byte"** button with a live 16-byte hex microscope, a **release provenance history timeline**, a searchable **800-package adoption survey**, a **local lockfile scanner**, and a **Node.js CLI** running the exact same code.

> **Experimental and not audited.** Independent pure-WebCrypto transparency tool; use official verifiers for production policy enforcement.
>
> **Origin, not safety.** Provenance proves which repository, commit, and CI workflow built an exact file. It does not audit code for bugs or malice, and missing provenance is neutral.

---

## What It Checks (Unified Order: Source Code → Downloaded File)

### npm (7 steps + separate publish attestation)
1. **Source & Workflow:** Reads the repository, commit SHA, CI workflow, and OIDC issuer from the short-lived Fulcio X.509 certificate (`1.3.6.1.4.1.57264.1.*`).
2. **Signing Certificate:** Verifies the X.509 certificate chain up to Sigstore's TUF trusted root (`web/trust/sigstore-trusted-root.json`), checks Code Signing EKU, and checks leaf validity at the verified Rekor signing time.
3. **Signed Build Claim:** Rebuilds the `DSSEv1` Pre-Authentication Encoding (PAE) and verifies the cryptographic signature with the leaf certificate's public key.
4. **Public Log Entry:** Verifies the RFC 6962 Merkle tree inclusion proof, C2SP signed checkpoint (supporting both Rekor v1 ECDSA P-256 and Rekor v2 Ed25519 keys), optional SET, and entry-to-DSSE binding (including Rekor v1 `dsse/0.0.1`, `intoto/0.0.2`, and Rekor v2 `hashedrekord/0.0.2` SHA-256 & SHA-384).
5. **File Hash in Claim:** Confirms the signed in-toto statement names this exact package version and its SHA-512 matches the downloaded tarball.
6. **Registry Signature:** Verifies npm's own ECDSA P-256 signature over `name@version:integrity` using npm's bundled public keys (`web/trust/npm-keys.json`).
7. **Downloaded File:** Downloads the tarball and hashes its bytes with SHA-512 to match `dist.integrity`.

The **npm publish attestation** (`publish/v0.1`, signed by npm's key) is verified and shown separately from SLSA build provenance.

### PyPI (PEP 740, 6 steps)
Steps 1–5 match the same order (Source & Workflow, Signing Certificate, Signed Build Claim, Public Log Entry, File Hash in Claim against SHA-256), and Step 6 hashes the downloaded wheel/sdist bytes from `files.pythonhosted.org` (with a local file picker fallback if a browser blocks cross-origin download). An HTTP 404 is shown neutrally as "Not published". Yanked releases and GitLab publishers are handled cleanly.

---

## 800-Package Provenance Survey (2026-12-30)

Committed dataset: `web/data/survey-dataset.json` · Reproducible script: `scripts/run-survey.mjs` (`npm run survey`).

- **Top 500 npm packages** (source: [wooorm/npm-high-impact](https://github.com/wooorm/npm-high-impact) `top-download.js`, fetched 2026-12-30):
  - **500 / 500 checked**, **0 errors**
  - **203 / 500 (40.6%)** published SLSA provenance — **203 / 203 cryptographically verified** by our WebCrypto core (DSSE + Fulcio chain + Rekor Merkle + checkpoint)
  - **297 / 500 (59.4%)** had no SLSA provenance published (neutral)
- **Top 300 PyPI packages** (source: [hugovk/top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) 30-day BigQuery dataset, source updated 2026-12-01, fetched 2026-12-30):
  - **300 / 300 checked**, **0 errors**
  - **155 / 300 (51.7%)** published PEP 740 provenance — **155 / 155 cryptographically verified** by our WebCrypto core (including 1 GitLab publisher)
  - **145 / 300 (48.3%)** had no PEP 740 provenance published (neutral)

*(Bulk survey skips binary tarball/wheel downloads to stay polite to registry CDNs and compares subject digests against registry metadata; single-package inspection and the CLI hash the full binary bytes.)*

---

## Correctness Evidence & Official Verifier Comparisons (2026-12-30)

- **Offline CI test suite (`npm test`):** **17/17 passed** from committed fixtures in `tests/fixtures/` with network access disabled (runs in GitHub Actions via `.github/workflows/test.yml`). Covers npm & PyPI baselines, 1-bit tampering across all layers, Rekor v2 Ed25519 checkpoint + `hashedrekord/v0.0.2`, stale/unknown trust roots returning `not_checked`, expired certificates, and lockfile aliases/workspaces/git/version ranges.
- **Live adversarial suite (`npm run test:live`):** **20/20 passed** against live registries.
- **Official `npm audit signatures` (npm CLI v11.21.2, `--ignore-scripts`):** **35/35 agreed, 0 disagreements** (13 SLSA verified, 22 registry-signed only). Saved in `docs/verification-comparison.json`.
- **Official `pypi-attestations`:** **7/7 matched** on valid + 6 tampered modes of `sigstore@4.6.0` (wheel, payload, signature, certificate, Merkle hash, checkpoint).
- **Official `sigstore-js`:** **7/8 matched** on valid + 7 tampered modes of `react@19.3.1`. The 1 expected difference: `sigstore-js` verifies DSSE bundle integrity without comparing npm's SHA-512 subject digest against tarball bytes (npm does that separately), while Provenance Lab checks it directly.
- **Official `sigstore-conformance` (16 DSSE & Rekor v2 cases):** **13/16 matched** (including Rekor v2 Ed25519 checkpoints, `hashedrekord/v0.0.2` SHA-256 & SHA-384, P-384 ephemeral keys, custom trust root, and all mismatch/expired/invalid-sig failure cases). All **3 mismatches** come from one unsupported feature: **RFC 3161 TSA timestamp verification**. Saved in `docs/conformance-report.json`.

---

## Running Locally & Refreshing Trust Roots

No `npm install` is needed — zero runtime dependencies (Node.js 20+).

```bash
# Serve the static site
python3 -m http.server 4180 --directory web

# Run the CLI
node cli/provenance-lab.mjs npm react@19.3.1
node cli/provenance-lab.mjs pypi sigstore@4.6.0
node cli/provenance-lab.mjs npm vite@8.4.6 --tamper tarball

# Run offline fixture tests (no network)
npm test

# Run live registry tests
npm run test:live

# Refresh bundled npm keys and Sigstore TUF trusted root
npm run refresh-trust
```

---

## Honest Limits

- **Experimental, not audited:** Built for transparency and learning, not audited for production enforcement.
- **RFC 3161 TSA timestamps not supported:** Rekor v2 bundles that omit `integratedTime` and rely on RFC 3161 TSA timestamps are reported as *Couldn't check*, never passed.
- **Bundled trust root snapshot:** `web/trust/npm-keys.json` and `web/trust/sigstore-trusted-root.json` were fetched **2026-12-30**. The site displays their age; if keys rotate before refresh, unknown keys yield *Couldn't check* (never *Broken*).
- **Large files (>50 MB):** Skipped in the browser and marked *Couldn't check*.

## License

MIT
