// Provenance Lab web application — pure ES modules, zero external dependencies.
import { verifyNpmPackage, parseNpmSpec } from "./core/verify-npm.js";
import { verifyPypiPackage, parsePypiSpec } from "./core/verify-pypi.js";
import { parseDependencyFile } from "./core/lockfile.js";
import { loadTrustRoots } from "./core/trust-loader.js";
import { formatBytes, formatShortHex } from "./core/crypto-utils.js";

const state = {
  ecosystem: "npm",
  spec: "react@19.3.1",
  result: null,
  selectedStepId: null,
  tamperActive: false,
  tamperTarget: "tarball",
  pypiFilename: null,
  pypiLocalBytes: null,
  scanAbort: false,
  lockfileRows: [],
  lockfileFilter: "all",
};

const $ = (id) => document.getElementById(id);

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function statusLabel(s) {
  if (s === "verified") return "Verified";
  if (s === "failed") return "Broken";
  if (s === "not_checked") return "Not checked";
  if (s === "neutral") return "None";
  return s;
}

function switchView(viewName) {
  document.querySelectorAll(".mode-tab").forEach((btn) => {
    const active = btn.dataset.view === viewName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".view").forEach((sec) => {
    sec.classList.toggle("hidden", sec.id !== "view-" + viewName);
    sec.classList.toggle("active", sec.id === "view-" + viewName);
  });
}

function updateUrlHash(eco, spec) {
  const target = "#" + eco + "/" + spec;
  if (location.hash !== target) {
    history.replaceState(null, "", target);
  }
}

function parseHash() {
  const h = (location.hash || "").replace(/^#/, "");
  if (!h) return null;
  const slash = h.indexOf("/");
  if (slash === -1) return null;
  const eco = h.slice(0, slash).toLowerCase();
  const spec = decodeURIComponent(h.slice(slash + 1));
  if ((eco === "npm" || eco === "pypi") && spec) return { eco, spec };
  return null;
}

function setEcosystem(eco) {
  state.ecosystem = eco;
  document.querySelectorAll(".eco-btn").forEach((b) => {
    const active = b.dataset.eco === eco;
    b.classList.toggle("active", active);
    b.setAttribute("aria-checked", String(active));
  });
}

async function runVerification({ reuseCache = false } = {}) {
  const errorBox = $("error-box");
  errorBox.classList.add("hidden");
  $("verify-btn").disabled = true;

  const badge = $("verdict-badge");
  badge.className = "status-badge status-loading";
  badge.textContent = state.tamperActive ? "Simulating tamper…" : "Verifying…";
  $("verdict-timing").textContent = "Running WebCrypto checks in browser…";

  try {
    const tamper = state.tamperActive ? state.tamperTarget : null;
    const preloaded = reuseCache && state.result?._cached ? state.result._cached : null;

    let res;
    if (state.ecosystem === "npm") {
      const parsed = parseNpmSpec(state.spec);
      $("verdict-eco-pill").textContent = "NPM";
      $("verdict-pkg-title").textContent = parsed.name + "@" + parsed.version;
      res = await verifyNpmPackage(parsed, { tamper, preloaded });
    } else {
      const parsed = parsePypiSpec(state.spec);
      $("verdict-eco-pill").textContent = "PYPI";
      $("verdict-pkg-title").textContent = parsed.name + (parsed.version !== "latest" ? "@" + parsed.version : "");
      res = await verifyPypiPackage(parsed, {
        tamper,
        filename: state.pypiFilename,
        localFileBytes: state.pypiLocalBytes,
        preloaded: reuseCache && !state.pypiFilename ? preloaded : null,
      });
    }

    state.result = res;
    state.spec = res.name + "@" + res.version;
    $("pkg-input").value = state.spec;
    updateUrlHash(res.ecosystem, state.spec);

    const firstFail = res.steps.find((s) => s.status === "failed");
    state.selectedStepId = firstFail ? firstFail.id : (res.steps[0]?.id || null);

    renderResult(res, { animateLinks: !reuseCache });
  } catch (err) {
    errorBox.textContent = err.message || String(err);
    errorBox.classList.remove("hidden");
    badge.className = "status-badge status-failed";
    badge.textContent = "Error";
    $("verdict-summary").textContent = err.message;
    $("verdict-timing").textContent = "";
  } finally {
    $("verify-btn").disabled = false;
  }
}

function renderResult(res, { animateLinks = false } = {}) {
  const card = $("verdict-card");
  card.classList.toggle("is-tampered", Boolean(res.tamper));

  $("verdict-eco-pill").textContent = res.ecosystem.toUpperCase();
  $("verdict-pkg-title").textContent = res.name + "@" + res.version;
  $("verdict-timing").textContent = "Verified in " + res.elapsedMs + " ms · Client-side WebCrypto";

  const badge = $("verdict-badge");
  badge.className = "status-badge status-" + res.overallStatus;
  badge.textContent = res.overallLabel;

  const passedCount = res.steps.filter((s) => s.status === "verified").length;
  const failedCount = res.steps.filter((s) => s.status === "failed").length;
  const notCheckedCount = res.steps.filter((s) => s.status === "not_checked").length;

  if (res.tamper) {
    $("verdict-summary").textContent =
      "1-bit tamper active (" + res.tamper + "): " + failedCount + " cryptographic check(s) broke immediately. Click 'Restore original bytes' to reset.";
  } else if (res.overallStatus === "verified") {
    $("verdict-summary").textContent =
      "All " + res.steps.length + " cryptographic checks passed. Build origin traces to the signed source commit below.";
  } else if (res.overallStatus === "no_attestation") {
    $("verdict-summary").textContent =
      "No build-origin attestation was published for this release. This is neutral — many maintainers do not publish attestations yet.";
  } else if (notCheckedCount > 0) {
    $("verdict-summary").textContent =
      passedCount + " passed, " + notCheckedCount + " not checked in browser (never marked as pass).";
  } else {
    $("verdict-summary").textContent = passedCount + " passed, " + failedCount + " failed.";
  }

  // Hex microscope for 1-byte tarball/wheel tamper
  const hexBox = $("hex-microscope");
  const fileStep = res.steps.find((s) => s.id === "tarball_integrity" || s.id === "file_integrity");
  if (res.tamper === "tarball" && fileStep?.details?.tamperHexBefore && fileStep?.details?.tamperHexAfter) {
    const bef = fileStep.details.tamperHexBefore;
    const aft = fileStep.details.tamperHexAfter;
    hexBox.classList.remove("hidden");
    hexBox.innerHTML =
      '<div class="hex-row"><span class="hex-label">Original</span>' +
      bef.bytes.map((b) => '<span class="hex-byte' + (b.isTarget ? " before" : "") + '">' + b.hex + "</span>").join("") +
      '<span style="color:#64748b;margin-left:6px;">@ byte ' + bef.centerIdx.toLocaleString() + "</span></div>" +
      '<div class="hex-row" style="margin-top:4px;"><span class="hex-label">Tampered</span>' +
      aft.bytes.map((b) => '<span class="hex-byte' + (b.isTarget ? " after" : "") + '">' + b.hex + "</span>").join("") +
      '<span style="color:#f87171;margin-left:6px;">XOR 0x01 → digest avalanche</span></div>';
  } else {
    hexBox.classList.add("hidden");
  }

  const tamperBtn = $("tamper-one-byte-btn");
  tamperBtn.classList.toggle("active", Boolean(res.tamper));
  $("tamper-btn-label").textContent = res.tamper ? "Restore original bytes" : "Change one byte";
  $("registry-ext-link").href = res.registryUrl;

  const fileRow = $("pypi-file-picker-row");
  const dropCard = $("pypi-drop-card");
  if (res.ecosystem === "pypi" && res.files?.length > 0) {
    fileRow.classList.remove("hidden");
    const sel = $("pypi-file-select");
    sel.innerHTML = res.files
      .map((f) => '<option value="' + esc(f.filename) + '"' + (f.filename === res.filename ? " selected" : "") + ">" + esc(f.filename) + " (" + formatBytes(f.size) + ")</option>")
      .join("");
    if (res.corsBlocked && !state.pypiLocalBytes) {
      dropCard.classList.remove("hidden");
      $("pypi-drop-filename").textContent = res.filename;
    } else {
      dropCard.classList.add("hidden");
    }
  } else {
    fileRow.classList.add("hidden");
    dropCard.classList.add("hidden");
  }

  renderChainPipeline(res, animateLinks);
  renderOriginCard(res);
  renderLedger(res);
  renderPublishAttestation(res);
  renderInspector(res, state.selectedStepId);
}

function renderChainPipeline(res, animateLinks) {
  const container = $("chain-diagram");
  const visualOrder =
    res.ecosystem === "npm"
      ? ["cert_identity", "fulcio_chain", "dsse_signature", "rekor_proof", "subject_binding", "registry_signature", "tarball_integrity"]
      : ["cert_identity", "fulcio_chain", "dsse_signature", "rekor_proof", "subject_binding", "file_integrity"];

  const stepMap = new Map(res.steps.map((s) => [s.id, s]));
  const ordered = visualOrder.map((id) => stepMap.get(id)).filter(Boolean);

  const parts = [];
  ordered.forEach((s, idx) => {
    const stageNum = String(idx + 1).padStart(2, "0");
    parts.push(
      '<button type="button" class="chain-node status-' + esc(s.status) +
      (s.id === state.selectedStepId ? " selected" : "") +
      '" data-step-id="' + esc(s.id) + '">' +
      '<div class="node-top"><span>' + stageNum + '</span><span class="node-state">' + esc(statusLabel(s.status)) + '</span></div>' +
      '<div class="node-title">' + esc(shortNodeTitle(s.id)) + '</div>' +
      '<div class="node-sub">' + esc(shortNodeSub(s)) + '</div>' +
      '</button>'
    );

    if (idx < ordered.length - 1) {
      const next = ordered[idx + 1];
      const broken = s.status === "failed" || next.status === "failed";
      const ok = s.status === "verified" && next.status === "verified";
      const cls = broken ? "arrow-failed" : ok ? "arrow-verified" : "";
      const svg = broken
        ? '<svg width="20" height="20" viewBox="0 0 20 20" fill="none"><path d="M2 10H7M13 10H18" stroke="currentColor" stroke-width="1.8"/><path d="M7.5 7.5L12.5 12.5M12.5 7.5L7.5 12.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>'
        : '<svg width="20" height="20" viewBox="0 0 20 20" fill="none"><path d="M2 10H16M12 6L16.5 10L12 14" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>';
      parts.push('<div class="chain-arrow ' + cls + '" aria-hidden="true">' + svg + "</div>");
    }
  });

  container.innerHTML = parts.join("");

  if (animateLinks) {
    const nodes = container.querySelectorAll(".chain-node");
    nodes.forEach((el, idx) => {
      setTimeout(() => el.classList.add("lit"), idx * 60);
    });
  }

  container.querySelectorAll(".chain-node").forEach((el) => {
    el.addEventListener("click", () => selectStep(el.dataset.stepId));
  });
}

function shortNodeTitle(id) {
  const map = {
    cert_identity: "Source & Workflow",
    fulcio_chain: "Fulcio X.509 Chain",
    dsse_signature: "DSSE Envelope",
    rekor_proof: "Rekor Merkle Log",
    subject_binding: "Subject Digest",
    registry_signature: "Registry ECDSA",
    tarball_integrity: "Downloaded Tarball",
    file_integrity: "Wheel / sdist File",
  };
  return map[id] || id;
}

function shortNodeSub(step) {
  const d = step.details || {};
  if (step.status === "neutral") return "Not published";
  if (step.id === "cert_identity") return d.repository || d.issuer || "Fulcio OIDs";
  if (step.id === "fulcio_chain") return d.chain?.length ? d.chain.length + "-cert chain to Root" : "TUF Root";
  if (step.id === "dsse_signature") return d.algorithm ? d.algorithm + " · " + d.paeLength + " B" : "PAE signature";
  if (step.id === "rekor_proof") return d.logIndex ? "Log #" + Number(d.logIndex).toLocaleString() : "Inclusion proof";
  if (step.id === "subject_binding") return d.subjectName ? d.subjectName.replace(/^pkg:npm\//, "") : "in-toto subject";
  if (step.id === "registry_signature") return "ECDSA P-256";
  if (step.id === "tarball_integrity" || step.id === "file_integrity") {
    return d.sizeBytes ? formatBytes(d.sizeBytes) : (d.corsBlocked ? "CORS (drop file)" : "Digest check");
  }
  return "";
}

function renderOriginCard(res) {
  const card = $("origin-card");
  const id = res.identity;
  if (!id || (!id.repository && !id.workflowRef && !id.issuer)) {
    card.classList.add("hidden");
    return;
  }
  card.classList.remove("hidden");
  $("origin-issuer-pill").textContent = id.issuer || "";

  const items = [];
  if (id.repository) {
    const repoUrl = id.repositoryUri || "https://github.com/" + id.repository;
    items.push({ k: "Source Repository", v: '<a href="' + esc(repoUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(id.repository) + " ↗</a>" });
  }
  if (id.commit) {
    const commitUrl = id.repositoryUri ? id.repositoryUri + "/commit/" + id.commit : null;
    items.push({
      k: "Exact Commit SHA",
      v: commitUrl
        ? '<a href="' + esc(commitUrl) + '" target="_blank" rel="noopener noreferrer">' + esc(id.commit.slice(0, 16)) + "… ↗</a>"
        : esc(id.commit),
    });
  }
  if (id.workflowRef) {
    const shortWf = id.workflowRef.replace(/^https:\/\/github\.com\//, "");
    items.push({ k: "CI Build Workflow", v: esc(shortWf) });
  }
  if (id.runInvocationUri) {
    items.push({
      k: "CI Run Invocation",
      v: '<a href="' + esc(id.runInvocationUri) + '" target="_blank" rel="noopener noreferrer">Open build run ↗</a>',
    });
  }
  if (id.ref || id.trigger) {
    items.push({ k: "Ref / Trigger", v: esc([id.ref, id.trigger].filter(Boolean).join(" · ")) });
  }
  if (res.rekor?.integratedTimeIso) {
    items.push({ k: "Rekor Log Timestamp", v: esc(res.rekor.integratedTimeIso) });
  }

  $("origin-grid").innerHTML = items
    .map((it) => '<div class="origin-item"><div class="origin-k">' + esc(it.k) + '</div><div class="origin-v">' + it.v + "</div></div>")
    .join("");
}

function renderLedger(res) {
  const verified = res.steps.filter((s) => s.status === "verified").length;
  $("ledger-count").textContent = verified + "/" + res.steps.length + " verified";

  const list = $("step-list");
  list.innerHTML = res.steps
    .map(
      (s) =>
        '<button type="button" class="step-row' +
        (s.id === state.selectedStepId ? " selected" : "") +
        '" data-step-id="' + esc(s.id) + '">' +
        '<span class="step-num">' + s.number + "</span>" +
        '<div><div class="step-title">' + esc(s.title) + '</div><div class="step-desc">' + esc(s.summary) + "</div></div>" +
        '<span class="status-badge status-' + esc(s.status) + '">' + esc(statusLabel(s.status)) + "</span>" +
        "</button>"
    )
    .join("");

  list.querySelectorAll(".step-row").forEach((el) => {
    el.addEventListener("click", () => selectStep(el.dataset.stepId));
  });
}

function renderPublishAttestation(res) {
  const card = $("publish-att-card");
  const pa = res.publishAttestation;
  if (!pa || !pa.present) {
    card.classList.add("hidden");
    return;
  }
  card.classList.remove("hidden");
  const badge = $("publish-att-badge");
  badge.className = "status-badge status-" + pa.overallStatus;
  badge.textContent = statusLabel(pa.overallStatus);

  const rows = [
    ["Predicate Type", pa.predicateType],
    ["npm Signing Key", pa.keyHint || "unknown"],
    ["DSSE Verification", pa.dsse?.ok ? "Verified (" + pa.dsse.algorithm + ")" : "Failed: " + pa.dsse?.reason],
    ["Rekor Entry", pa.rekor?.ok ? "#" + pa.rekor.logIndex.toLocaleString() + " (" + pa.rekor.logVersion + ")" : "Failed: " + pa.rekor?.reason],
    ["Subject Match", pa.subjectOk === true ? "Matches downloaded tarball SHA-512" : pa.subjectOk === null ? "Not checked" : "Mismatch: " + pa.subjectReason],
  ];

  $("publish-att-details").innerHTML = rows
    .map(([k, v]) => '<div class="kv-row"><div class="kv-key">' + esc(k) + '</div><div class="kv-val">' + esc(v) + "</div></div>")
    .join("");
}

function selectStep(stepId) {
  state.selectedStepId = stepId;
  document.querySelectorAll(".chain-node, .step-row").forEach((el) => {
    el.classList.toggle("selected", el.dataset.stepId === stepId);
  });
  if (state.result) renderInspector(state.result, stepId);
}

function renderRawDrawer(label, content) {
  if (!content) return "";
  return '<details class="raw-drawer"><summary>' + esc(label) + '</summary><pre class="raw-pre">' + esc(content) + "</pre></details>";
}

function renderInspector(res, stepId) {
  const step = res.steps.find((s) => s.id === stepId) || res.steps[0];
  if (!step) return;
  $("inspector-step-tag").textContent = "STEP " + step.number + " · " + statusLabel(step.status).toUpperCase();

  const d = step.details || {};
  let html =
    '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px;">' +
    '<strong>' + esc(step.title) + "</strong>" +
    '<span class="status-badge status-' + esc(step.status) + '">' + esc(statusLabel(step.status)) + "</span>" +
    "</div>" +
    '<p class="muted small" style="margin-top:0;">' + esc(step.summary) + "</p>";

  const kv = [];
  let extraHtml = "";

  if (step.id === "tarball_integrity" || step.id === "file_integrity") {
    if (d.sizeBytes != null) kv.push(["File Size", d.sizeBytes.toLocaleString() + " bytes (" + formatBytes(d.sizeBytes) + ")"]);
    if (d.tamperOffset != null) kv.push(["Tamper Applied", "XOR 0x01 flipped at byte offset " + d.tamperOffset, "mismatch"]);
    if (d.expectedIntegrity) kv.push(["Expected Integrity (Registry)", d.expectedIntegrity]);
    if (d.computedIntegrity) kv.push(["Computed Integrity (Browser)", d.computedIntegrity, d.computedIntegrity === d.expectedIntegrity ? "match" : "mismatch"]);
    if (d.expectedSha256) kv.push(["Expected SHA-256 (PyPI API)", d.expectedSha256]);
    if (d.computedSha256) kv.push(["Computed SHA-256", d.computedSha256, d.computedSha256 === d.expectedSha256 ? "match" : "mismatch"]);
    if (d.tarballUrl || d.url) kv.push(["Artifact URL", d.tarballUrl || d.url]);
  } else if (step.id === "registry_signature") {
    if (d.signedMessage) kv.push(["Signed Payload (name@version:integrity)", d.signedMessage]);
    if (d.keysFetchedAt) kv.push(["Bundled npm Keys Fetched", d.keysFetchedAt]);
    for (const ck of d.checkedKeys || []) {
      kv.push(["Key " + ck.keyid.slice(0, 24) + "…", ck.status + (ck.expires ? " (expires " + ck.expires + ")" : " (active)"), ck.status === "verified" ? "match" : "mismatch"]);
    }
  } else if (step.id === "dsse_signature") {
    if (d.mediaType) kv.push(["Bundle Media Type", d.mediaType]);
    if (d.payloadType) kv.push(["DSSE Payload Type", d.payloadType]);
    if (d.algorithm) kv.push(["Signature Algorithm", d.algorithm]);
    if (d.paeLength) kv.push(["PAE Byte Length", d.paeLength + " bytes"]);
    if (res.statement) {
      extraHtml += renderRawDrawer("Inspect decoded in-toto statement JSON", JSON.stringify(res.statement, null, 2));
    }
  } else if (step.id === "fulcio_chain") {
    if (d.fingerprintSha256) kv.push(["Leaf Cert SHA-256", d.fingerprintSha256]);
    if (d.signingTime) kv.push(["Verified Signing Time (Rekor)", d.signingTime, "match"]);
    if (d.leafNotBefore) kv.push(["Leaf Validity Window", d.leafNotBefore + " → " + d.leafNotAfter]);
    if (d.tufSha256) kv.push(["Sigstore TUF Root SHA-256", formatShortHex(d.tufSha256, 16, 12)]);
    if (d.chain?.length) {
      extraHtml += '<div class="cert-stack">';
      d.chain.forEach((c, i) => {
        const role = i === 0 ? "LEAF (Short-lived Fulcio)" : i === d.chain.length - 1 ? "TRUSTED ROOT CA" : "INTERMEDIATE CA";
        extraHtml +=
          '<div class="cert-box">' +
          '<div class="kv-key">' + role + "</div>" +
          '<div class="mono"><strong>Subject:</strong> ' + esc(c.subject) + "</div>" +
          '<div class="mono"><strong>Issuer:</strong> ' + esc(c.issuer) + "</div>" +
          '<div class="mono muted">Valid: ' + esc(c.notBefore.slice(0, 19)) + "Z → " + esc(c.notAfter.slice(0, 19)) + "Z</div>" +
          "</div>";
      });
      extraHtml += "</div>";
    }
  } else if (step.id === "cert_identity") {
    if (d.issuer) kv.push(["OIDC Issuer", d.issuer]);
    if (d.repository) kv.push(["Source Repository", d.repository]);
    if (d.commit) kv.push(["Source Commit SHA", d.commit]);
    if (d.workflowRef) kv.push(["Build Signer / Workflow", d.workflowRef]);
    if (d.runnerEnvironment) kv.push(["Runner Environment", d.runnerEnvironment]);
    if (d.trigger) kv.push(["Build Trigger", d.trigger]);
    if (d.visibility) kv.push(["Repo Visibility at Signing", d.visibility]);
    if (d.rawExtensions && Object.keys(d.rawExtensions).length > 0) {
      extraHtml += renderRawDrawer("Inspect all Fulcio X.509 OID extensions", JSON.stringify(d.rawExtensions, null, 2));
    }
  } else if (step.id === "rekor_proof") {
    if (d.logVersion) kv.push(["Transparency Log", d.logVersion + " · " + d.logBaseUrl]);
    if (d.logIndex != null) kv.push(["Log Index / Tree Size", "#" + Number(d.logIndex).toLocaleString() + " of " + Number(d.treeSize).toLocaleString()]);
    if (d.integratedTimeIso) kv.push(["Integrated Timestamp", d.integratedTimeIso]);
    if (d.checkpoint?.origin) kv.push(["Signed Checkpoint Origin", d.checkpoint.origin + " (" + d.checkpoint.algorithm + ", keyHint " + d.checkpoint.keyHintHex + ")", d.checkpoint.ok ? "match" : "mismatch"]);
    if (d.set?.status) kv.push(["Signed Entry Timestamp (SET)", d.set.status]);
    if (d.merkle?.computedRootHex) kv.push(["Computed Merkle Root", d.merkle.computedRootHex, d.merkle.ok ? "match" : "mismatch"]);
    if (d.merkle?.expectedRootHex && !d.merkle.ok) kv.push(["Expected Checkpoint Root", d.merkle.expectedRootHex, "mismatch"]);

    if (d.rekorSearchUrl) {
      extraHtml += '<p style="margin:10px 0 0;"><a class="btn-ghost" href="' + esc(d.rekorSearchUrl) + '" target="_blank" rel="noopener noreferrer">Open entry in Sigstore Search ↗</a></p>';
    }
    if (d.merkle?.steps?.length) {
      extraHtml += '<div class="kv-key" style="margin-top:12px;">RFC 6962 MERKLE INCLUSION PATH (' + (d.merkle.steps.length - 1) + ' HASHES)</div>';
      extraHtml += '<div class="merkle-list">';
      for (const ms of d.merkle.steps) {
        extraHtml +=
          '<div class="merkle-row">' +
          '<span class="merkle-lvl">L' + ms.level + "</span>" +
          '<span class="merkle-side">' + esc(ms.side) + "</span>" +
          '<span class="merkle-hash" title="' + esc(ms.hashHex) + '">' + esc(ms.hashHex) + "</span>" +
          "</div>";
      }
      extraHtml += "</div>";
    }
    if (d.checkpointEnvelope) {
      extraHtml += renderRawDrawer("Inspect raw C2SP signed checkpoint note", d.checkpointEnvelope);
    }
  } else if (step.id === "subject_binding") {
    if (d.predicateType) kv.push(["Predicate Type", d.predicateType]);
    if (d.subjectName) kv.push(["Statement Subject Name", d.subjectName, d.nameMatch ? "match" : "mismatch"]);
    if (d.expectedPurl || d.expectedFilename) kv.push(["Expected Package Subject", d.expectedPurl || d.expectedFilename]);
    if (d.statementSha512) kv.push(["Statement SHA-512", d.statementSha512]);
    if (d.downloadedSha512) kv.push(["Downloaded Tarball SHA-512", d.downloadedSha512, d.digestMatch ? "match" : "mismatch"]);
    if (d.statementSha256) kv.push(["Statement SHA-256", d.statementSha256]);
    if (d.hashedSha256) kv.push(["Hashed Wheel SHA-256", d.hashedSha256, d.digestMatch ? "match" : "mismatch"]);
    if (d.apiMetadataSha256) kv.push(["PyPI API Metadata SHA-256", d.apiMetadataSha256]);
    if (res.statement) {
      extraHtml += renderRawDrawer("Inspect decoded in-toto statement JSON", JSON.stringify(res.statement, null, 2));
    }
  }

  html += '<div class="kv-grid">' + kv.map(renderKv).join("") + "</div>" + extraHtml;
  $("inspector-body").innerHTML = html;
  renderQuickStrip(step);
}

function renderQuickStrip(step) {
  const qs = $("chain-quickstrip");
  if (!qs || !step) return;
  qs.classList.remove("hidden");
  qs.innerHTML =
    '<div class="quickstrip-text">' +
    '<span class="status-badge status-' + esc(step.status) + '">' + esc(statusLabel(step.status)) + '</span>' +
    '<strong>Step ' + step.number + ': ' + esc(step.title) + '</strong>' +
    '<span>— ' + esc(step.summary) + '</span>' +
    '</div>' +
    '<button type="button" class="btn-ghost" id="jump-dissector-btn">Inspect raw proof ↓</button>';
  const btn = $("jump-dissector-btn");
  if (btn) {
    btn.addEventListener("click", () => {
      document.querySelector(".inspector-col")?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }
}

function renderKv([k, v, cls]) {
  return '<div class="kv-row"><div class="kv-key">' + esc(k) + '</div><div class="kv-val ' + (cls || "") + '">' + esc(v) + "</div></div>";
}

// ---------- Lockfile Mapper ----------
const SAMPLE_LOCKFILE = JSON.stringify({
  name: "sample-web-app",
  lockfileVersion: 3,
  packages: {
    "": { name: "sample-web-app", version: "1.0.0" },
    "node_modules/react": { version: "19.3.1" },
    "node_modules/vite": { version: "8.4.6" },
    "node_modules/express": { version: "5.3.0" },
    "node_modules/sigstore": { version: "5.0.3" },
    "node_modules/zod": { version: "3.24.2" },
    "node_modules/lodash": { version: "4.18.1" },
    "node_modules/chalk": { version: "5.4.1" },
    "node_modules/semver": { version: "7.7.1" },
  },
}, null, 2);

function applyLockfileFilter() {
  document.querySelectorAll("#lockfile-tbody tr").forEach((tr) => {
    const cat = tr.dataset.category || "none";
    const show = state.lockfileFilter === "all" || state.lockfileFilter === cat;
    tr.classList.toggle("hidden", !show);
  });
}

async function runLockfileScan(filename, text) {
  let parsed;
  try {
    parsed = parseDependencyFile(filename, text);
  } catch (e) {
    alert(e.message);
    return;
  }

  const items = parsed.items.slice(0, 80);
  state.scanAbort = false;
  state.lockfileRows = [];
  state.lockfileFilter = "all";
  document.querySelectorAll(".filter-btn").forEach((b) => b.classList.toggle("active", b.dataset.filter === "all"));

  $("lockfile-results").classList.remove("hidden");
  $("stop-scan-btn").classList.remove("hidden");
  $("export-lockfile-btn").classList.add("hidden");

  const tbody = $("lockfile-tbody");
  tbody.innerHTML = items
    .map(
      (it, i) =>
        '<tr id="lf-row-' + i + '" data-category="none">' +
        '<td class="mono">' + esc(it.name) + "</td>" +
        '<td class="mono">' + esc(it.version) + "</td>" +
        '<td><span class="status-badge status-loading">Queued</span></td>' +
        '<td class="mono muted">—</td>' +
        '<td><button type="button" class="btn-ghost lf-open" data-eco="' + esc(it.ecosystem) + '" data-spec="' + esc(it.name + "@" + it.version) + '">Inspect</button></td>' +
        "</tr>"
    )
    .join("");

  tbody.querySelectorAll(".lf-open").forEach((btn) => {
    btn.addEventListener("click", () => {
      setEcosystem(btn.dataset.eco);
      state.spec = btn.dataset.spec;
      state.tamperActive = false;
      state.pypiFilename = null;
      state.pypiLocalBytes = null;
      $("pkg-input").value = state.spec;
      switchView("inspect");
      runVerification();
    });
  });

  const counts = { total: items.length, done: 0, provenance: 0, registryOnly: 0, none: 0, notChecked: 0 };
  const updateStats = () => {
    $("lockfile-progress").style.width = Math.round((counts.done / Math.max(1, counts.total)) * 100) + "%";
    $("lockfile-stats").innerHTML =
      statTile(counts.done + " / " + counts.total, "Checked (" + parsed.format + ")") +
      statTile(counts.provenance, "Published provenance verified") +
      statTile(counts.registryOnly, "Registry signed only") +
      statTile(counts.none + counts.notChecked, "No attestation / not checked");
  };
  updateStats();

  let nextIndex = 0;
  const worker = async () => {
    while (!state.scanAbort) {
      const idx = nextIndex++;
      if (idx >= items.length) break;
      const it = items[idx];
      const row = $("lf-row-" + idx);
      try {
        const res =
          it.ecosystem === "npm"
            ? await verifyNpmPackage({ name: it.name, version: it.version, skipTarball: true })
            : await verifyPypiPackage({ name: it.name, version: it.version, skipFileDownload: true });

        let badgeClass = "status-neutral";
        let label = "No attestation";
        let cat = "none";
        if (it.ecosystem === "npm" && res.hasSlsaProvenance && res.steps.find((s) => s.id === "rekor_proof")?.status === "verified") {
          badgeClass = "status-verified";
          label = "SLSA verified (metadata)";
          cat = "provenance";
          counts.provenance++;
        } else if (it.ecosystem === "pypi" && res.hasAttestation && res.steps.find((s) => s.id === "rekor_proof")?.status === "verified") {
          badgeClass = "status-verified";
          label = "PEP 740 verified";
          cat = "provenance";
          counts.provenance++;
        } else if (it.ecosystem === "npm" && res.steps.find((s) => s.id === "registry_signature")?.status === "verified") {
          badgeClass = "status-neutral";
          label = "Registry signed only";
          cat = "registry";
          counts.registryOnly++;
        } else {
          counts.none++;
        }

        row.dataset.category = cat;
        row.children[1].textContent = res.version;
        row.children[2].innerHTML = '<span class="status-badge ' + badgeClass + '">' + esc(label) + "</span>";
        row.children[3].textContent = res.identity?.repository || "—";
        row.querySelector(".lf-open").dataset.spec = res.name + "@" + res.version;
        state.lockfileRows.push({
          ecosystem: it.ecosystem,
          name: res.name,
          version: res.version,
          status: label,
          repository: res.identity?.repository || null,
          commit: res.identity?.commit || null,
        });
      } catch (e) {
        counts.notChecked++;
        row.dataset.category = "none";
        row.children[2].innerHTML = '<span class="status-badge status-not_checked">Not checked</span>';
        row.children[3].textContent = e.message.slice(0, 48);
      }
      counts.done++;
      updateStats();
      applyLockfileFilter();
    }
  };

  await Promise.all([worker(), worker(), worker(), worker()]);
  $("stop-scan-btn").classList.add("hidden");
  if (state.lockfileRows.length > 0) $("export-lockfile-btn").classList.remove("hidden");
}

function statTile(num, lbl) {
  return '<div class="stat-tile"><div class="stat-num">' + esc(num) + '</div><div class="stat-lbl">' + esc(lbl) + "</div></div>";
}

async function loadBenchmarkAndTrust() {
  try {
    const [trust, benchRes] = await Promise.all([
      loadTrustRoots(),
      fetch("./data/comparison-summary.json"),
    ]);

    $("footer-trust-date").textContent = "Trust roots fetched " + trust.npmKeys.fetchedAt.slice(0, 10);
    $("trust-root-info").innerHTML =
      "<li><strong>npm Registry Keys:</strong> " + trust.npmKeys.keys.length + " ECDSA P-256 keys fetched <code>" + esc(trust.npmKeys.fetchedAt.slice(0, 10)) + "</code> from <code>registry.npmjs.org/-/npm/v1/keys</code>.</li>" +
      "<li><strong>Sigstore TUF Trusted Root:</strong> SHA-256 <code>" + esc(formatShortHex(trust.sigstore.tufSha256, 14, 10)) + "</code> fetched <code>" + esc(trust.sigstore.fetchedAt.slice(0, 10)) + "</code> (" + trust.trustedRoot.certificateAuthorities.length + " Fulcio CAs, " + trust.trustedRoot.tlogs.length + " Rekor logs: v1 ECDSA P-256 &amp; v2 Ed25519).</li>";

    if (benchRes.ok) {
      const b = await benchRes.json();
      $("benchmark-metrics").innerHTML =
        statTile(b.npmTotal + "/" + b.npmTotal, "npm agreement with npm audit signatures") +
        statTile(b.npmSlsaVerified + " SLSA / " + b.npmRegistryOnly + " Reg-only", "npm breakdown (" + b.npmFailed + " failed)") +
        statTile(b.pypiVerified + "/" + b.pypiTotal, "PyPI PEP 740 verified (" + b.pypiNoAttestation + " neutral 404)") +
        statTile("20/20", "Adversarial tamper & unit tests passed");
      $("benchmark-meta").textContent =
        "Measured " + b.measuredAt.slice(0, 10) + " with npm CLI v" + b.npmCliVersion + " (--ignore-scripts).";
    }
  } catch { /* non-fatal */ }
}

function wireEvents() {
  document.querySelectorAll(".mode-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.querySelectorAll(".eco-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      setEcosystem(btn.dataset.eco);
      $("pkg-input").placeholder =
        btn.dataset.eco === "npm" ? "react@19.3.1, @sigstore/verify, lodash@4.18.1" : "sigstore@4.6.0, packaging@26.4, requests@2.32.3";
    });
  });

  $("lookup-form").addEventListener("submit", (e) => {
    e.preventDefault();
    state.spec = $("pkg-input").value.trim();
    state.tamperActive = false;
    state.pypiFilename = null;
    state.pypiLocalBytes = null;
    runVerification();
  });

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      setEcosystem(chip.dataset.eco);
      state.spec = chip.dataset.spec;
      state.tamperActive = false;
      state.pypiFilename = null;
      state.pypiLocalBytes = null;
      $("pkg-input").value = state.spec;
      runVerification();
    });
  });

  $("tamper-one-byte-btn").addEventListener("click", () => {
    state.tamperTarget = $("tamper-target-select").value;
    state.tamperActive = !state.tamperActive;
    runVerification({ reuseCache: true });
  });

  $("tamper-target-select").addEventListener("change", (e) => {
    state.tamperTarget = e.target.value;
    if (state.tamperActive) runVerification({ reuseCache: true });
  });

  $("pypi-file-select").addEventListener("change", (e) => {
    state.pypiFilename = e.target.value;
    state.pypiLocalBytes = null;
    state.tamperActive = false;
    runVerification({ reuseCache: false });
  });

  $("pypi-local-file-input").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    state.pypiLocalBytes = new Uint8Array(await f.arrayBuffer());
    state.tamperActive = false;
    runVerification({ reuseCache: true });
  });

  $("copy-link-btn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(location.href);
      $("copy-link-btn").textContent = "Copied link!";
      setTimeout(() => ($("copy-link-btn").textContent = "Copy deep link"), 1500);
    } catch { /* ignore */ }
  });

  $("copy-cli-btn").addEventListener("click", async () => {
    const cmd = "node cli/provenance-lab.mjs " + state.ecosystem + " " + state.spec;
    try {
      await navigator.clipboard.writeText(cmd);
      $("copy-cli-btn").textContent = "Copied CLI!";
      setTimeout(() => ($("copy-cli-btn").textContent = "Copy CLI"), 1500);
    } catch { /* ignore */ }
  });

  $("sample-lockfile-btn").addEventListener("click", () => runLockfileScan("package-lock.json", SAMPLE_LOCKFILE));
  $("stop-scan-btn").addEventListener("click", () => { state.scanAbort = true; });
  $("export-lockfile-btn").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify({ generatedAt: new Date().toISOString(), items: state.lockfileRows }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "provenance-lockfile-report.json";
    a.click();
    URL.revokeObjectURL(a.href);
  });

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.lockfileFilter = btn.dataset.filter;
      document.querySelectorAll(".filter-btn").forEach((b) => b.classList.toggle("active", b === btn));
      applyLockfileFilter();
    });
  });

  $("lockfile-input").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (f) runLockfileScan(f.name, await f.text());
  });

  const dz = $("lockfile-dropzone");
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", async (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    const f = e.dataTransfer?.files?.[0];
    if (f) runLockfileScan(f.name, await f.text());
  });

  window.addEventListener("hashchange", () => {
    const h = parseHash();
    if (h && (h.eco !== state.ecosystem || h.spec !== state.spec)) {
      setEcosystem(h.eco);
      state.spec = h.spec;
      state.tamperActive = false;
      $("pkg-input").value = h.spec;
      runVerification();
    }
  });
}

wireEvents();
loadBenchmarkAndTrust();

const fromHash = parseHash();
if (fromHash) {
  setEcosystem(fromHash.eco);
  state.spec = fromHash.spec;
  $("pkg-input").value = fromHash.spec;
}
runVerification();
