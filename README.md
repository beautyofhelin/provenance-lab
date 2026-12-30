# Provenance Lab

**[Open it live](https://beautyofhelin.github.io/provenance-lab/)**

![Provenance Lab verifying react@19.3.1 live in the browser](docs/preview.png)

Provenance Lab shows where any **npm** or **PyPI** package file was actually built, verifying its Sigstore cryptographic proof live in your browser with zero runtime dependencies and no backend. Open any package to get a plain-English origin answer, flip one byte to watch the math break, explore a release provenance timeline, or browse a visual 800-package adoption survey.

> **Origin, not safety.** Provenance proves which repository, commit, and CI workflow built an exact file — it does not audit code for bugs or malice, and missing provenance is neutral. **Experimental and not audited.**

## Quick Start

Zero runtime dependencies (Node.js 20+):

```bash
# Open the web app locally
python3 -m http.server 4180 --directory web

# Run the CLI (same verification core)
node cli/provenance-lab.mjs npm react@19.3.1
node cli/provenance-lab.mjs pypi sigstore@4.6.0
node cli/provenance-lab.mjs npm vite@8.4.6 --tamper tarball

# Run the offline CI suite (31 fixture, regression & fuzz tests — no network)
npm test

# Refresh bundled npm keys and Sigstore TUF trusted root
npm run refresh-trust
```

---

## What It Verifies (Source Code → Downloaded File)

1. **Source & Workflow:** Extracts repository, commit SHA, CI workflow, and OIDC issuer from the short-lived Fulcio X.509 certificate (`1.3.6.1.4.1.57264.1.*`) and compares it neutrally against the repository declared in package metadata (noting that renames, monorepos, and separate release repos like `numpy/numpy-release` are normal).
2. **Signing Certificate:** Verifies the X.509 chain up to Sigstore's TUF trusted root (`web/trust/sigstore-trusted-root.json`), Code Signing EKU, and leaf validity at every verified signing timestamp (Rekor `integratedTime` and/or **RFC 3161 TSA** `genTime`).
3. **Signed Build Claim:** Rebuilds `DSSEv1` PAE and verifies the signature with the leaf certificate's public key.
4. **Public Log Entry:** Verifies the RFC 6962 Merkle inclusion proof (showing the shard's own leaf index alongside its tree size, with the global log index labeled separately), C2SP signed checkpoint (Rekor v1 ECDSA P-256 and Rekor v2 Ed25519), optional SET, entry binding (`dsse/0.0.1`, `intoto/0.0.2`, `hashedrekord/v0.0.2` SHA-256 & SHA-384), and **RFC 3161 TSA timestamps** (CMS `SignedData`, TSA chain, `id-kp-timeStamping` EKU, `messageImprint`, `genTime`).
5. **File Hash in Claim:** Confirms the signed in-toto statement names this exact package file and its SHA-512 (npm) or SHA-256 (PyPI) matches the downloaded bytes.
6. **Registry Signature (npm):** Verifies npm's ECDSA P-256 signature over `name@version:integrity` using `web/trust/npm-keys.json`. The npm `publish/v0.1` attestation is verified and shown separately.
7. **Downloaded File:** Downloads and hashes the tarball or wheel right in the browser (with a local file picker fallback if a browser blocks cross-origin wheel downloads).

---

## 800-Package Provenance Survey (2026-12-30)

On **2026-12-30**, **203 of these top 500 npm packages (40.6%)** and **155 of these top 300 PyPI packages (51.7%)** had cryptographically verified build provenance. *These percentages describe only these two popularity lists, not all of npm or PyPI.*

- **npm top 500** ([wooorm/npm-high-impact](https://github.com/wooorm/npm-high-impact) `top-download.js`, fetched 2026-12-30): **500/500 checked**, **0 errors**, **203 published & cryptographically verified**, **297 absent**.
- **PyPI top 300** ([hugovk/top-pypi-packages](https://hugovk.github.io/top-pypi-packages/) 30-day dataset, updated 2026-12-01, fetched 2026-12-30): **300/300 checked**, **0 errors**, **155 published & cryptographically verified** (including 1 GitLab publisher, `jeepney`), **145 absent**.
- **Independent verification:** Recounted directly from `web/data/survey-dataset.json` and spot-checked on a seeded random sample of 60 rows (35 npm + 25 PyPI, seed `20261230`) via `tests/audit-survey.mjs`: **60/60 matched, 0 mismatches, 0 errors**.

---

## Conformance & Official Verifier Comparisons (2026-12-30)

Saved in `docs/conformance-report.json` and `docs/verification-comparison.json`:

- **Official `sigstore-conformance`:** **16/16 matched (100%)** across all applicable keyless Fulcio DSSE & Rekor v2 cases (including Ed25519 checkpoints, `hashedrekord/v0.0.2` SHA-256 & SHA-384, P-384 ephemeral keys, and RFC 3161 TSA timestamps). Out of **80 total** `bundle-verify` directories, **63** non-DSSE `messageSignature` blob-signing cases and **1** intentionally malformed JSON fixture (`bundle-malformed-json_fail`) are excluded.
- **Official `pypi-attestations`:** **7/7 matched (100%)** on valid + 6 tampered modes of `sigstore@4.6.0`.
- **Official `sigstore-js`:** **7/8 matched** on valid + 7 tampered modes of `react@19.3.1` (the 1 expected difference: `sigstore-js` does not compare npm's SHA-512 DSSE subject digest against tarball bytes, while Provenance Lab checks it directly).
- **Official `npm audit signatures` (npm CLI v11.21.2, `--ignore-scripts`):** **35/35 agreed, 0 disagreements** (13 SLSA verified, 22 registry-signed only).
- **Offline CI suite (`npm test`):** **31/31 passed** with network access disabled (fixtures, chronological parallel-line history regressions, Rekor shard-vs-global index, all 5 RFC 3161 TSA failure modes, HTTP 429 retry/backoff, clearing results between lookups, input validation, cancelled overlapping checks, and 200+ malformed DER/X.509/TSA/JSON/lockfile fuzz inputs). Runs automatically in `.github/workflows/test.yml`.

---

## Honest Limits

- **Experimental, not audited:** Independent transparency tool; use official Sigstore/npm/PyPI verifiers for production policy enforcement.
- **Scope:** Verifies keyless Fulcio X.509 DSSE attestations (npm SLSA, PyPI PEP 740, Rekor v1/v2, RFC 3161 TSA). Non-DSSE blob signatures (`messageSignature`) and detached public keys are outside scope.
- **Bundled trust roots:** `web/trust/npm-keys.json` and `web/trust/sigstore-trusted-root.json` were fetched **2026-12-30**. The site shows their age; if keys rotate before running `npm run refresh-trust`, unknown keys report *Couldn't check* (never *Broken*).
- **Large files (>50 MB):** Skipped in the browser and marked *Couldn't check*.

## License

MIT
