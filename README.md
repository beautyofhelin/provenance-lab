# Provenance Lab

Type any npm or PyPI package and watch, step by step in your browser, the cryptographic proof of where that exact file was built.

Everything runs client-side with standard WebCrypto and zero runtime dependencies — no backend, no server proxy, no lockfile uploads. The exact same ES modules also power a local Node.js CLI.

> **Experimental and not audited.** This is an independent transparency and learning tool, not an audited policy engine.
>
> **Origin, not safety.** Cryptographic provenance proves which repository, commit, and CI workflow built a specific tarball or wheel. It does not audit code for bugs or malice, and a package without published provenance is neutral — not bad.

---

## What It Checks

### npm packages (7 steps + separate publish attestation)
1. **Tarball integrity:** Downloads the tarball from `dist.tarball`, hashes its bytes with SHA-512, and compares against `dist.integrity`.
2. **npm registry signature:** Verifies the ECDSA P-256 signature in `dist.signatures` over `name@version:integrity` using npm's public keys bundled in `web/trust/npm-keys.json` (fetched 2026-12-30, since `registry.npmjs.org/-/npm/v1/keys` does not send CORS headers).
3. **DSSE signature over PAE:** Rebuilds the `DSSEv1` Pre-Authentication Encoding and verifies the signature with the Fulcio leaf certificate's public key.
4. **Fulcio X.509 certificate chain:** Parses the DER certificate, checks the Code Signing EKU, builds the full cryptographic chain up to the Sigstore TUF trusted root (`web/trust/sigstore-trusted-root.json`, fetched 2026-12-30), and checks leaf validity at the verified Rekor signing time.
5. **Certificate build identity:** Extracts the Fulcio OID extensions (`1.3.6.1.4.1.57264.1.*`) for OIDC issuer, source repository, exact commit SHA, CI workflow, runner environment, and build run link.
6. **Rekor inclusion proof & signed checkpoint:** Verifies the RFC 6962 Merkle tree inclusion path, the C2SP signed checkpoint (supporting both Rekor v1 ECDSA P-256 and Rekor v2 Ed25519 keys from the TUF root), optional SET, and entry-to-DSSE binding so a valid log entry from another package cannot be swapped in.
7. **Statement subject binding:** Checks that the in-toto statement's subject package URL and SHA-512 digest match the downloaded tarball byte for byte.

The **npm publish attestation** (`publish/v0.1`, signed by npm's own key) is verified and displayed separately from **SLSA build provenance**, because it proves registry publication rather than source build origin.

### PyPI packages (PEP 740, 6 steps)
- Lists release files from the PyPI JSON API (`/pypi/<pkg>/<ver>/json`) and lets you switch between wheels and sdists.
- Downloads the wheel from `files.pythonhosted.org` and hashes its bytes with SHA-256 (if a browser ever blocks cross-origin download, the step is marked **Not checked** — never pass — and a local file dropzone lets you hash your own file without uploading it).
- Fetches PEP 740 provenance from `/integrity/<pkg>/<ver>/<filename>/provenance`. An HTTP 404 is shown as neutral ("No PEP 740 attestation published").
- Runs the same DSSE PAE, Fulcio X.509 chain, certificate/publisher identity, Rekor Merkle + checkpoint, and subject digest checks.

---

## Interactive Features

- **Connected Chain of Custody:** Visual pipeline from Source Commit to Downloaded File that lights up link by link; click any node to inspect the raw certificate chain, Merkle sibling hashes, C2SP checkpoint note, or decoded in-toto statement.
- **Break the Proof ("Change one byte"):** Flip a single bit in memory on the tarball, DSSE payload, DSSE signature, Fulcio certificate, Merkle hash, checkpoint signature, or subject digest. Tarball flips show a 16-byte hex microscope around the exact flipped byte and fracture the broken links in real time.
- **Deep links:** Share any package directly via `#npm/react@19.3.1` or `#pypi/sigstore@4.6.0`.
- **Local Lockfile Mapper:** Drop a `package-lock.json`, `package.json`, or `requirements.txt` locally in the browser (never uploaded) to map which dependencies publish origin proofs, filter by status, or export a JSON report.

---

## How It Differs from Existing Tools

| Tool | Where it runs | What it does |
| --- | --- | --- |
| `npm audit signatures` | Local CLI on installed `node_modules` | Checks registry signatures & attestations, prints pass/fail without exposing commit/workflow origin or Merkle steps. |
| `npmjs.com` / `pypi.org` badges | Registry web UI | Server-rendered badge; visitor trusts the registry's own page without independent client-side verification. |
| `search.sigstore.dev` | Browser | Explores raw Rekor entries by log index or hash; does not fetch packages, hash tarballs, or check npm registry keys. |
| **Provenance Lab** | Browser (WebCrypto) + shared zero-dep CLI | Independent end-to-end verification for both npm and PyPI, live 1-bit tamper workbench across 7 layers, local lockfile mapper, and full cryptographic dissection. |

---

## Running Locally

No `npm install` is required — there are zero runtime dependencies (Node.js 20+ recommended for WebCrypto).

```bash
# Serve the static site locally
python3 -m http.server 4180 --directory web
# Open http://127.0.0.1:4180

# Run the CLI (uses the exact same verification modules as the browser)
node cli/provenance-lab.mjs npm react@19.3.1
node cli/provenance-lab.mjs npm vite@8.4.6 --tamper tarball
node cli/provenance-lab.mjs pypi sigstore@4.6.0
node cli/provenance-lab.mjs npm @sigstore/verify@latest --json

# Run the 20-case adversarial & unit test suite
npm test

# Re-run the live comparison against npm audit signatures (installs in /tmp with --ignore-scripts)
npm run compare
```

---

## Measured Results (2026-12-30)

- **Adversarial & unit tests:** **20/20 passed** (`tests/adversarial.test.mjs`) — covers changed tarball/wheel byte, changed DSSE payload, changed DSSE signature, changed Fulcio certificate, tampered Merkle proof hash, tampered checkpoint signature, wrong subject digest, wrong subject name, swapped Rekor entry from another package, expired leaf certificate, untrusted/empty CA root, tampered root CA, scoped packages, neutral 404s, and `not_checked` behavior.
- **Comparison with `npm audit signatures` (npm CLI v11.21.2, `--ignore-scripts`):** **35/35 npm packages agreed, 0 disagreements** (13 verified SLSA provenance + 22 registry-signed only, 0 failures). Full output is saved in `docs/verification-comparison.json`.
- **PyPI PEP 740 check:** **10/10 packages checked** (7 verified PEP 740 provenance, 3 neutral HTTP 404, 0 failures).
- **Real browser check:** Tested in Chrome, Firefox, and WebKit across `1421x763`, `820x1180`, and `390x844` with zero console errors and zero horizontal overflow.

---

## Honest Limits

- **Not audited:** Written as an independent pure-WebCrypto implementation for transparency and exploration. Use official verifiers (`npm audit signatures`, `sigstore`, `pypi-attestations`) for production enforcement.
- **Bundled trust root snapshot:** `web/trust/npm-keys.json` and `web/trust/sigstore-trusted-root.json` were fetched on **2026-12-30**. If npm or Sigstore rotates keys in the future, those JSON files must be refreshed.
- **Large files:** Files over 50 MB are skipped in the browser and marked **Not checked** to avoid memory spikes.
- **Rekor v2 live specimen:** Both Rekor v1 (ECDSA P-256) and Rekor v2 (Ed25519) keys are loaded from the Sigstore TUF root and supported by the checkpoint verifier, though all 20 live verified packages in the 2026-12-30 benchmark happened to be logged on Rekor v1.

---

## Credits & References

- [Sigstore](https://www.sigstore.dev/) (Fulcio, Rekor, TUF trusted root, and bundle specifications)
- [SLSA Provenance](https://slsa.dev/) and [in-toto Attestation Framework](https://in-toto.io/)
- [DSSE (Dead Simple Signing Envelope)](https://github.com/secure-systems-lab/dsse)
- [npm Provenance](https://docs.npmjs.com/generating-provenance-statements)
- [PEP 740 — Index support for digital attestations (PyPI)](https://peps.python.org/pep-0740/)
- [C2SP Signed Note / Checkpoint format](https://c2sp.org/signed-note)

## License

MIT
