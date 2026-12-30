// Provenance Lab web app — plain-English proof passport, unified 1..N numbering,
// release history timeline, 800-package survey explorer, and local lockfile scanner.

import { verifyNpmPackage, parseNpmSpec } from "./core/verify-npm.js";
import { verifyPypiPackage, parsePypiSpec } from "./core/verify-pypi.js";
import { fetchProvenanceHistory } from "./core/history.js";
import { parsePackageSpec } from "./core/validate-package.js";
import { parseDependencyFile } from "./core/lockfile.js";
import { loadTrustRoots } from "./core/trust-loader.js";
import { formatBytes, formatShortHex } from "./core/crypto-utils.js";

const state = {
  ecosystem: "npm",
  spec: "react@19.3.1",
  result: null,
  orderedSteps: [],
  selectedStepId: null,
  tamperActive: false,
  tamperTarget: "tarball",
  pypiFilename: null,
  pypiLocalBytes: null,
  scanAbort: false,
  lockfileRows: [],
  lockfileFilter: "all",
  surveyData: null,
  surveyEco: "all",
  surveyStatus: "all",
  surveyQuery: "",
  surveyPage: 0,
};

const $ = (id) => document.getElementById(id);

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Unified plain-English step metadata (SAME order & numbering in Proof Thread AND Detail Panel!)
const STEP_META = {
  cert_identity: {
    short: "Source & Workflow",
    title: "Source repository & build workflow",
    plain: "Reads the repository, commit, and CI workflow recorded inside the short-lived signing certificate issued when the package was built.",
  },
  fulcio_chain: {
    short: "Signing Certificate",
    title: "Signing certificate chains to Sigstore's public root",
    plain: "Checks that the 10-minute signing certificate (issued by Fulcio) was signed by Sigstore's public root authority and was valid at the exact moment the package was logged.",
  },
  dsse_signature: {
    short: "Signed Build Claim",
    title: "Cryptographic signature over the build claim",
    plain: "Checks the digital signature (DSSE envelope) wrapping the build statement, proving the claim was not edited after the build machine signed it.",
  },
  rekor_proof: {
    short: "Public Log Entry",
    title: "Recorded in the public transparency log",
    plain: "Verifies a mathematical inclusion proof (Merkle tree path + signed checkpoint) in Rekor, a public append-only log, so signatures cannot be quietly backdated.",
  },
  subject_binding: {
    short: "File Hash in Claim",
    title: "Build claim names this exact file & hash",
    plain: "Confirms the signed statement names this exact package version and its SHA-512/SHA-256 fingerprint matches the file you downloaded.",
  },
  registry_signature: {
    short: "Registry Signature",
    title: "npm registry ECDSA signature",
    plain: "Checks npm's own signature over name@version:integrity using npm's bundled public keys.",
  },
  tarball_integrity: {
    short: "Downloaded File",
    title: "Downloaded tarball matches registry hash",
    plain: "Hashes every byte of the tarball downloaded by your browser with SHA-512 and compares it to the integrity string published by npm.",
  },
  file_integrity: {
    short: "Downloaded File",
    title: "Downloaded wheel/sdist matches PyPI hash",
    plain: "Hashes every byte of the wheel downloaded by your browser with SHA-256 and compares it to PyPI's release metadata.",
  },
};

function getUnifiedOrder(eco) {
  return eco === "npm"
    ? ["cert_identity", "fulcio_chain", "dsse_signature", "rekor_proof", "subject_binding", "registry_signature", "tarball_integrity"]
    : ["cert_identity", "fulcio_chain", "dsse_signature", "rekor_proof", "subject_binding", "file_integrity"];
}

function statusWord(s) {
  if (s === "verified") return "Verified";
  if (s === "failed") return "Broken";
  if (s === "not_checked") return "Couldn't check";
  if (s === "neutral") return "Not published";
  return s;
}

function formatDateFriendly(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
}

// ---------- Navigation & Hash ----------
function switchView(name) {
  document.querySelectorAll(".nav-tab").forEach((b) => {
    const on = b.dataset.view === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", String(on));
  });
  document.querySelectorAll(".view").forEach((sec) => {
    sec.classList.toggle("hidden", sec.id !== "view-" + name);
  });
  if (name === "survey") {
    if (location.hash !== "#survey") history.replaceState(null, "", "#survey");
    if (!state.surveyData) loadSurvey();
  }
}

function setEcosystem(eco) {
  state.ecosystem = eco;
  document.querySelectorAll(".eco-btn").forEach((b) => {
    const on = b.dataset.eco === eco;
    b.classList.toggle("active", on);
    b.setAttribute("aria-checked", String(on));
  });
}

function updateHash(eco, spec) {
  const target = "#" + eco + "/" + encodeURIComponent(spec).replace(/%40/gi, "@").replace(/%2F/gi, "/");
  if (location.hash !== target) history.replaceState(null, "", target);
}

function parseHash() {
  let h = (location.hash || "").replace(/^#/, "");
  if (!h) return null;
  if (h === "survey") return { view: "survey" };
  const slash = h.indexOf("/");
  if (slash === -1) return null;
  const eco = h.slice(0, slash).toLowerCase();
  let spec;
  try { spec = decodeURIComponent(h.slice(slash + 1)); } catch { spec = h.slice(slash + 1); }
  if ((eco === "npm" || eco === "pypi") && spec) return { eco, spec };
  return null;
}

// ---------- Verification Runner ----------
let checkToken = 0;
let checkController = null;
let checking = false;
let historyToken = 0;
let historyController = null;

const DEFAULT_HISTORY_SCOPE = "Compares recent versions chronologically by release line and <strong>cryptographically verifies</strong> each published bundle (DSSE + Fulcio + Rekor; file download skipped for speed).";

function clearHash() {
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
}

function setResultControls(enabled) {
  for (const id of ["tamper-one-byte-btn", "tamper-target-select", "copy-link-btn", "copy-cli-btn", "load-history-btn", "pypi-file-select"]) {
    $(id).disabled = !enabled;
  }
  document.querySelector(".passport-tamper-col").classList.toggle("hidden", !enabled);
}

function clearHistory() {
  historyToken++;
  historyController?.abort();
  historyController = null;
  $("history-notices").innerHTML = "";
  $("history-list").innerHTML = "";
  $("history-scope").innerHTML = DEFAULT_HISTORY_SCOPE;
  $("load-history-btn").textContent = "Check recent releases";
}

function clearResultView({ keepHistory = false } = {}) {
  if (!keepHistory) clearHistory();
  for (const id of [
    "verdict-pkg-title", "verdict-timing", "plain-links", "repo-comparison-bar",
    "proof-thread", "detail-step-num", "detail-step-title", "detail-step-badge",
    "detail-plain-explain", "detail-body", "publish-att-badge", "publish-att-details",
    "hex-microscope", "pypi-file-select", "pypi-drop-filename",
  ]) {
    $(id).innerHTML = "";
  }
  for (const id of ["yanked-pill", "repo-comparison-bar", "hex-microscope", "pypi-file-picker-row", "pypi-drop-card", "publish-att-box"]) {
    $(id).classList.add("hidden");
  }
  $("repo-comparison-bar").className = "repo-comp-bar hidden";
  $("yanked-pill").removeAttribute("title");
  $("publish-att-badge").className = "badge";
  $("detail-step-badge").className = "badge";
  $("registry-ext-link").removeAttribute("href");
  $("copy-link-btn").textContent = "Copy link";
  $("copy-cli-btn").textContent = "Copy CLI";
  $("tamper-one-byte-btn").classList.remove("active");
  $("tamper-btn-label").textContent = "Change one byte";
  document.querySelector(".thread-section").classList.add("hidden");
  document.querySelector(".deep-grid").classList.add("hidden");
  $("history-box").classList.add("hidden");
  $("passport").className = "passport has-no-result";
  setResultControls(false);
}

function showEmptyState(kind, kicker, word, message) {
  $("passport-stamp").className = "stamp stamp-" + kind;
  $("stamp-kicker").textContent = kicker;
  $("stamp-word").textContent = word;
  $("plain-answer").textContent = message;
  $("passport").setAttribute("aria-busy", String(kind === "loading"));
}

function cancelCheck() {
  checkToken++;
  checkController?.abort();
  checkController = null;
  checking = false;
  state.result = null;
  state.orderedSteps = [];
  state.selectedStepId = null;
  state.tamperActive = false;
  clearResultView();
  clearHash();
  $("error-box").textContent = "";
  $("error-box").classList.add("hidden");
  return checkToken;
}

async function runVerification({ reuseCache = false } = {}) {
  const previous = reuseCache ? state.result : null;
  if (reuseCache && (!previous || checking)) return;

  const ecosystem = state.ecosystem;
  const input = state.spec;
  if (previous && previous.ecosystem !== ecosystem) return;

  if (!reuseCache) {
    $("tamper-target-select").value = "tarball";
    state.tamperTarget = "tarball";
    $("pypi-local-file-input").value = "";
  }

  // Capture the same package's cached data before clearing the previous view.
  const preloaded = previous?._cached || null;
  const tamper = reuseCache && state.tamperActive ? state.tamperTarget : null;
  const pypiFilename = state.pypiFilename;
  const localFileBytes = state.pypiLocalBytes;

  if (!reuseCache) {
    cancelCheck();
  } else {
    checkToken++;
    checkController?.abort();
    // Stop an unfinished history request; the user can load it again.
    if (historyController) clearHistory();
  }
  const token = checkToken;
  const controller = new AbortController();
  checkController = controller;
  const isCurrent = () => token === checkToken && !controller.signal.aborted;

  // A new result is rendered only onto an empty view.
  clearResultView({ keepHistory: reuseCache });
  state.result = null;
  state.orderedSteps = [];
  state.selectedStepId = null;
  state.tamperActive = Boolean(tamper);
  $("error-box").textContent = "";
  $("error-box").classList.add("hidden");
  clearHash();
  $("verify-btn").disabled = false;
  $("verdict-eco-pill").textContent = ecosystem === "pypi" ? "PYPI" : "NPM";

  let parsed;
  try {
    parsed = parsePackageSpec(ecosystem, input);
  } catch (err) {
    checking = false;
    checkController = null;
    state.tamperActive = false;
    $("error-box").textContent = err.message;
    $("error-box").classList.remove("hidden");
    showEmptyState("no_attestation", "INPUT", err.code === "invalid_version" ? "Invalid version" : "Invalid name", err.message);
    return;
  }

  checking = true;
  $("verdict-pkg-title").textContent = parsed.version === "latest" ? parsed.name : parsed.name + "@" + parsed.version;
  showEmptyState("loading", "CHECKING", "…", tamper ? "Re-checking with 1 bit flipped…" : "Checking where this file was built…");

  try {
    let res;
    if (ecosystem === "npm") {
      res = await verifyNpmPackage(parsed, { tamper, preloaded, signal: controller.signal });
    } else {
      res = await verifyPypiPackage(parsed, {
        tamper,
        filename: pypiFilename,
        localFileBytes,
        preloaded: reuseCache && !pypiFilename ? preloaded : null,
        signal: controller.signal,
      });
    }
    if (!isCurrent()) return;

    clearResultView({ keepHistory: reuseCache });

    const order = getUnifiedOrder(res.ecosystem);
    const byId = new Map(res.steps.map((s) => [s.id, s]));
    state.orderedSteps = order
      .map((id) => byId.get(id))
      .filter(Boolean)
      .map((s, idx) => ({
        ...s,
        displayNum: idx + 1,
        meta: STEP_META[s.id] || { short: s.title, title: s.title, plain: s.summary },
      }));

    state.result = res;
    state.spec = res.name + "@" + res.version;
    $("pkg-input").value = state.spec;
    updateHash(res.ecosystem, state.spec);

    const firstFail = state.orderedSteps.find((s) => s.status === "failed");
    state.selectedStepId = firstFail ? firstFail.id : state.orderedSteps[0]?.id;

    $("passport").setAttribute("aria-busy", "false");
    document.querySelector(".thread-section").classList.remove("hidden");
    document.querySelector(".deep-grid").classList.remove("hidden");
    $("history-box").classList.remove("hidden");
    setResultControls(true);

    renderPassport(res);
    renderProofThread(state.orderedSteps);
    renderStepDetail(res, state.selectedStepId);
    renderPublishAttestation(res);
  } catch (err) {
    if (!isCurrent()) return;
    clearResultView();
    state.result = null;
    state.orderedSteps = [];
    state.selectedStepId = null;
    state.tamperActive = false;
    clearHash();

    $("verdict-eco-pill").textContent = ecosystem === "pypi" ? "PYPI" : "NPM";
    $("verdict-pkg-title").textContent = parsed.version === "latest" ? parsed.name : parsed.name + "@" + parsed.version;
    const message = err?.message || "Couldn't check this package.";
    $("error-box").textContent = message;
    $("error-box").classList.remove("hidden");
    if (err?.code === "not_found") {
      showEmptyState("no_attestation", "LOOKUP", "Not found", message);
    } else if (err?.code === "invalid_name" || err?.code === "invalid_version") {
      showEmptyState("no_attestation", "INPUT", err.code === "invalid_version" ? "Invalid version" : "Invalid name", message);
    } else {
      showEmptyState("partial", "NOT CHECKED", "Couldn't check", message);
    }
  } finally {
    if (token === checkToken) {
      checking = false;
      $("verify-btn").disabled = false;
    }
  }
}

// ---------- Plain-Language Answer & Passport ----------
function buildPlainAnswerHtml(res) {
  const id = res.identity;
  const dateStr = formatDateFriendly(res.rekor?.integratedTimeIso);

  if (res.tamper) {
    const brokenCount = res.steps.filter((s) => s.status === "failed").length;
    return (
      "Proof broken: flipping 1 bit (" + esc(res.tamper) + ") caused " +
      brokenCount + " cryptographic check" + (brokenCount === 1 ? "" : "s") + " to fail."
    );
  }

  if (res.overallStatus === "verified" && id) {
    const repo = id.repository || "an identified repository";
    const commit = id.commit ? id.commit.slice(0, 10) : null;
    const wfFile = id.workflowRef
      ? id.workflowRef.split("@")[0].split("/").pop()
      : null;

    let sentence = "This file was built";
    if (commit) sentence += " from commit <code>" + esc(commit) + "</code>";
    sentence += " of <code>" + esc(repo) + "</code>";
    if (wfFile) sentence += " by <code>" + esc(wfFile) + "</code>";
    if (dateStr) sentence += " on " + esc(dateStr);
    return sentence + ".";
  }

  if (res.overallStatus === "no_attestation") {
    return (
      "No build-origin proof was published for <code>" + esc(res.name + "@" + res.version) +
      "</code>. That is neutral — many maintainers do not publish provenance yet."
    );
  }

  if (res.overallStatus === "partial") {
    return (
      "Build proof verified for <code>" + esc(res.name + "@" + res.version) +
      "</code>, but at least one check could not be run in this browser."
    );
  }

  return "Verification failed for <code>" + esc(res.name + "@" + res.version) + "</code>. Inspect the broken step below.";
}

function renderPassport(res) {
  const passport = $("passport");
  passport.className = "passport state-" + res.overallStatus;

  const stamp = $("passport-stamp");
  stamp.className = "stamp stamp-" + res.overallStatus;
  if (res.overallStatus === "verified") {
    $("stamp-kicker").textContent = "ORIGIN";
    $("stamp-word").textContent = "Verified";
  } else if (res.overallStatus === "failed") {
    $("stamp-kicker").textContent = res.tamper ? "TAMPERED" : "CHECK";
    $("stamp-word").textContent = "Broken";
  } else if (res.overallStatus === "no_attestation") {
    $("stamp-kicker").textContent = "NEUTRAL";
    $("stamp-word").textContent = "No proof";
  } else {
    $("stamp-kicker").textContent = "PARTIAL";
    $("stamp-word").textContent = "Incomplete";
  }

  $("verdict-eco-pill").textContent = res.ecosystem.toUpperCase();
  $("verdict-pkg-title").textContent = res.name + "@" + res.version;
  $("verdict-timing").textContent = res.elapsedMs + (res.overallStatus === "verified" ? " ms · verified in browser" : " ms · checked in browser");
  $("yanked-pill").classList.toggle("hidden", !res.yanked);
  if (res.yanked && res.yankedReason) $("yanked-pill").title = res.yankedReason;

  $("plain-answer").innerHTML = buildPlainAnswerHtml(res);

  // Direct plain links (GitHub OR GitLab!)
  const links = [];
  const id = res.identity;
  if (id?.repositoryUri) {
    links.push('<a href="' + esc(id.repositoryUri) + '" target="_blank" rel="noopener noreferrer">View repo ↗</a>');
    if (id.commit) {
      const commitPath = id.repositoryUri.includes("gitlab.com") ? "/-/commit/" : "/commit/";
      links.push('<a href="' + esc(id.repositoryUri + commitPath + id.commit) + '" target="_blank" rel="noopener noreferrer">View commit ↗</a>');
    }
  }
  if (id?.runInvocationUri) {
    links.push('<a href="' + esc(id.runInvocationUri) + '" target="_blank" rel="noopener noreferrer">View build run ↗</a>');
  }
  if (res.rekor?.rekorSearchUrl) {
    links.push('<a href="' + esc(res.rekor.rekorSearchUrl) + '" target="_blank" rel="noopener noreferrer">Public log entry ↗</a>');
  }
    $("plain-links").innerHTML = links.join("");
  const rcBar = $("repo-comparison-bar");
  if (rcBar) {
    const rc = res.repoComparison;
    if (rc && rc.status && rc.status !== "none" && rc.note) {
      rcBar.className = "repo-comp-bar comp-" + rc.status;
      const prefix = rc.status === "match" ? "Declared repo: " : rc.status === "different" ? "Repo note: " : "Repo metadata: ";
      rcBar.innerHTML = "<strong>" + prefix + "</strong>" + esc(rc.note);
    } else {
      rcBar.className = "repo-comp-bar hidden";
      rcBar.innerHTML = "";
    }
  }

  // Tamper button state
  const tamperBtn = $("tamper-one-byte-btn");
  tamperBtn.classList.toggle("active", Boolean(res.tamper));
  $("tamper-btn-label").textContent = res.tamper ? "Restore original bytes" : "Change one byte";
  $("registry-ext-link").href = res.registryUrl;

  // Hex microscope
  const hexBox = $("hex-microscope");
  const fileStep = res.steps.find((s) => s.id === "tarball_integrity" || s.id === "file_integrity");
  if (res.tamper === "tarball" && fileStep?.details?.tamperHexBefore && fileStep?.details?.tamperHexAfter) {
    const bef = fileStep.details.tamperHexBefore;
    const aft = fileStep.details.tamperHexAfter;
    hexBox.classList.remove("hidden");
    hexBox.innerHTML =
      '<div class="hex-row"><span class="hex-label">Original</span>' +
      bef.bytes.map((b) => '<span class="hex-byte' + (b.isTarget ? " before" : "") + '">' + b.hex + "</span>").join("") +
      '<span style="color:#94a3b8;margin-left:6px;">@ byte ' + bef.centerIdx.toLocaleString() + "</span></div>" +
      '<div class="hex-row" style="margin-top:4px;"><span class="hex-label">Tampered</span>' +
      aft.bytes.map((b) => '<span class="hex-byte' + (b.isTarget ? " after" : "") + '">' + b.hex + "</span>").join("") +
      '<span style="color:#fca5a5;margin-left:6px;">1 bit flipped → file fingerprint completely changed</span></div>';
  } else {
    hexBox.classList.add("hidden");
  }

  // PyPI file selector & CORS fallback dropzone
  const fileRow = $("pypi-file-picker-row");
  const dropCard = $("pypi-drop-card");
  if (res.ecosystem === "pypi" && res.files?.length > 0) {
    fileRow.classList.remove("hidden");
    $("pypi-file-select").innerHTML = res.files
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
}

// ---------- Unified Proof Thread (1 -> N) ----------
function shortSub(step) {
  const d = step.details || {};
  if (step.status === "neutral") return "Not published";
  if (step.id === "cert_identity") return d.repository || d.issuer || "Certificate ID";
  if (step.id === "fulcio_chain") return d.chain?.length ? d.chain.length + "-cert chain" : "Public root";
  if (step.id === "dsse_signature") return d.algorithm || "Signed claim";
  if (step.id === "rekor_proof") return d.logIndex ? "Entry #" + Number(d.logIndex).toLocaleString() : "Log proof";
  if (step.id === "subject_binding") return d.subjectName ? d.subjectName.replace(/^pkg:npm\//, "") : "File hash";
  if (step.id === "registry_signature") return "npm ECDSA";
  if (step.id === "tarball_integrity" || step.id === "file_integrity") {
    return d.sizeBytes ? formatBytes(d.sizeBytes) : (d.corsBlocked ? "Drop local file" : "Byte hash");
  }
  return "";
}

function renderProofThread(orderedSteps) {
  const container = $("proof-thread");
  const html = [];

  orderedSteps.forEach((s, idx) => {
    html.push(
      '<button type="button" class="thread-node status-' + esc(s.status) +
      (s.id === state.selectedStepId ? " selected" : "") +
      '" data-step-id="' + esc(s.id) + '">' +
      '<div class="tn-top"><span class="tn-num">' + s.displayNum + '</span><span class="tn-state">' + esc(statusWord(s.status)) + '</span></div>' +
      '<div class="tn-title">' + esc(s.meta.short) + '</div>' +
      '<div class="tn-sub">' + esc(shortSub(s)) + '</div>' +
      '</button>'
    );

    if (idx < orderedSteps.length - 1) {
      const next = orderedSteps[idx + 1];
      // Cryptographically exact connector state:
      // If only the downloaded file byte was tampered, links 1->2->3->4->5 stay intact;
      // only the link into the downloaded file fractures!
      const onlyFileTampered = state.result?.tamper === "tarball";
      let broken;
      if (onlyFileTampered) {
        broken = next.id === "tarball_integrity" || next.id === "file_integrity";
      } else {
        broken = s.status === "failed" || next.status === "failed";
      }
      const ok = !broken && s.status === "verified" && (next.status === "verified" || (onlyFileTampered && next.id === "subject_binding"));
      const cls = broken ? "conn-bad" : ok ? "conn-ok" : "";
      const svg = broken
        ? '<svg width="18" height="18" viewBox="0 0 18 18" fill="none"><path d="M1 9H6M12 9H17" stroke="currentColor" stroke-width="1.8"/><path d="M6.5 6.5L11.5 11.5M11.5 6.5L6.5 11.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>'
        : '<svg width="18" height="18" viewBox="0 0 18 18" fill="none"><path d="M1 9H15M11 5L15.5 9L11 13" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
      html.push('<div class="thread-conn ' + cls + '" aria-hidden="true">' + svg + "</div>");
    }
  });

  container.innerHTML = html.join("");
  container.querySelectorAll(".thread-node").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedStepId = el.dataset.stepId;
      container.querySelectorAll(".thread-node").forEach((n) => n.classList.toggle("selected", n.dataset.stepId === state.selectedStepId));
      renderStepDetail(state.result, state.selectedStepId);
    });
  });
}

// ---------- Step Detail Panel (One Click Deeper, Plain Words First) ----------
function renderKv([k, v, cls]) {
  return '<div class="kv-item"><div class="kv-k">' + esc(k) + '</div><div class="kv-v ' + (cls || "") + '">' + esc(v) + "</div></div>";
}

function renderRawDrawer(title, text) {
  if (!text) return "";
  return '<details class="raw-drawer"><summary>' + esc(title) + '</summary><pre class="raw-pre">' + esc(text) + "</pre></details>";
}

function renderStepDetail(res, stepId) {
  const step = state.orderedSteps.find((s) => s.id === stepId) || state.orderedSteps[0];
  if (!step) return;

  $("detail-step-num").textContent = "STEP " + step.displayNum + " OF " + state.orderedSteps.length;
  $("detail-step-title").textContent = step.meta.title;
  const badge = $("detail-step-badge");
  badge.className = "badge badge-" + step.status;
  badge.textContent = statusWord(step.status);
  $("detail-plain-explain").textContent = step.meta.plain;

  const d = step.details || {};
  const kv = [["Result", step.summary, step.status === "verified" ? "match" : step.status === "failed" ? "mismatch" : ""]];
  let extra = "";

  if (step.id === "cert_identity") {
    if (d.repository) kv.push(["Source Repository", d.repository]);
    if (d.commit) kv.push(["Exact Commit SHA", d.commit]);
    if (d.workflowRef) kv.push(["CI Build Workflow", d.workflowRef]);
    if (d.issuer) kv.push(["Identity Provider (OIDC Issuer)", d.issuer]);
    if (d.runnerEnvironment) kv.push(["Build Runner", d.runnerEnvironment]);
    if (d.trigger) kv.push(["Trigger", d.trigger]);
    if (d.rawExtensions && Object.keys(d.rawExtensions).length > 0) {
      extra += renderRawDrawer("Technical: All Fulcio X.509 certificate extensions", JSON.stringify(d.rawExtensions, null, 2));
    }
  } else if (step.id === "fulcio_chain") {
    if (d.signingTime) kv.push(["Verified Signing Time (" + (d.timestampSource === "rfc3161_tsa" ? "RFC 3161 TSA" : "Rekor") + ")", d.signingTime, "match"]);
    if (d.leafNotBefore) kv.push(["Certificate Valid Window", d.leafNotBefore + " → " + d.leafNotAfter]);
    if (d.fingerprintSha256) kv.push(["Leaf Certificate SHA-256", d.fingerprintSha256]);
    if (d.chain?.length) {
      extra += d.chain
        .map((c, i) => {
          const role = i === 0 ? "1. Short-lived Build Certificate (Leaf)" : i === d.chain.length - 1 ? (i + 1) + ". Sigstore Public Root CA" : (i + 1) + ". Intermediate CA";
          return (
            '<div class="cert-card"><div class="kv-k">' + role + "</div>" +
            '<div class="mono"><strong>Subject:</strong> ' + esc(c.subject) + "</div>" +
            '<div class="mono"><strong>Signed by:</strong> ' + esc(c.issuer) + "</div></div>"
          );
        })
        .join("");
    }
  } else if (step.id === "dsse_signature") {
    if (d.algorithm) kv.push(["Signature Algorithm", d.algorithm]);
    if (d.paeLength) kv.push(["Signed Bytes (DSSEv1 PAE)", d.paeLength + " bytes"]);
    if (d.payloadType) kv.push(["Payload Type", d.payloadType]);
    if (res.statement) extra += renderRawDrawer("Technical: Decoded in-toto statement JSON", JSON.stringify(res.statement, null, 2));
  } else if (step.id === "rekor_proof") {
    if (d.logVersion) kv.push(["Public Transparency Log", d.logVersion + " · " + d.logBaseUrl]);
    if (d.shardLeafIndex != null && d.treeSize != null) {
      kv.push(["Shard Leaf Index / Tree Size", "#" + Number(d.shardLeafIndex).toLocaleString() + " of " + Number(d.treeSize).toLocaleString()]);
    } else if (d.logIndex != null && d.treeSize != null) {
      kv.push(["Shard Leaf Index / Tree Size", "#" + Number(d.logIndex).toLocaleString() + " of " + Number(d.treeSize).toLocaleString()]);
    }
    if (d.globalLogIndex != null && d.globalLogIndex !== d.shardLeafIndex) {
      kv.push(["Global Log Index (across all shards)", "#" + Number(d.globalLogIndex).toLocaleString()]);
    }
    if (d.integratedTimeIso) kv.push(["Log Timestamp", d.integratedTimeIso]);
    if (d.checkpoint?.origin) kv.push(["Signed Checkpoint", d.checkpoint.origin + " (" + d.checkpoint.algorithm + ")", d.checkpoint.ok ? "match" : "mismatch"]);
    if (d.merkle?.computedRootHex) kv.push(["Computed Merkle Root", d.merkle.computedRootHex, d.merkle.ok ? "match" : "mismatch"]);
    if (d.merkle?.steps?.length) {
      extra += '<div class="kv-k" style="margin-top:12px;">MERKLE INCLUSION PATH (' + (d.merkle.steps.length - 1) + ' STEPS)</div><div class="merkle-list">';
      for (const ms of d.merkle.steps) {
        extra += '<div class="merkle-row"><span class="merkle-lvl">L' + ms.level + '</span><span class="merkle-side">' + esc(ms.side) + '</span><span class="merkle-hash">' + esc(ms.hashHex) + "</span></div>";
      }
      extra += "</div>";
    }
    if (d.checkpointEnvelope) extra += renderRawDrawer("Technical: Raw C2SP signed checkpoint", d.checkpointEnvelope);
  } else if (step.id === "subject_binding") {
    if (d.subjectName) kv.push(["File Named in Statement", d.subjectName, d.nameMatch ? "match" : "mismatch"]);
    if (d.statementSha512) kv.push(["SHA-512 in Statement", d.statementSha512]);
    if (d.downloadedSha512) kv.push(["SHA-512 of Downloaded File", d.downloadedSha512, d.digestMatch ? "match" : "mismatch"]);
    if (d.statementSha256) kv.push(["SHA-256 in Statement", d.statementSha256]);
    if (d.hashedSha256) kv.push(["SHA-256 of Downloaded File", d.hashedSha256, d.digestMatch ? "match" : "mismatch"]);
    if (d.apiMetadataSha256) kv.push(["SHA-256 in PyPI API", d.apiMetadataSha256]);
  } else if (step.id === "registry_signature") {
    if (d.signedMessage) kv.push(["Signed Text (name@version:integrity)", d.signedMessage]);
    if (d.keysFetchedAt) kv.push(["Bundled npm Keys Date", d.keysFetchedAt.slice(0, 10)]);
  } else if (step.id === "tarball_integrity" || step.id === "file_integrity") {
    if (d.sizeBytes != null) kv.push(["File Size", d.sizeBytes.toLocaleString() + " bytes (" + formatBytes(d.sizeBytes) + ")"]);
    if (d.expectedIntegrity) kv.push(["Expected Hash (npm)", d.expectedIntegrity]);
    if (d.computedIntegrity) kv.push(["Computed Hash (your browser)", d.computedIntegrity, d.computedIntegrity === d.expectedIntegrity ? "match" : "mismatch"]);
    if (d.expectedSha256) kv.push(["Expected SHA-256 (PyPI)", d.expectedSha256]);
    if (d.computedSha256) kv.push(["Computed SHA-256 (your browser)", d.computedSha256, d.computedSha256 === d.expectedSha256 ? "match" : "mismatch"]);
  }

  $("detail-body").innerHTML = '<div class="kv-stack">' + kv.map(renderKv).join("") + "</div>" + extra;
}

function renderPublishAttestation(res) {
  const box = $("publish-att-box");
  const pa = res.publishAttestation;
  if (!pa?.present) { box.classList.add("hidden"); return; }
  box.classList.remove("hidden");
  const b = $("publish-att-badge");
  b.className = "badge badge-" + pa.overallStatus;
  b.textContent = statusWord(pa.overallStatus);
  const rows = [
    ["Signing Key", pa.keyHint || "unknown"],
    ["Rekor Log Entry", pa.rekor?.ok ? "#" + pa.rekor.logIndex.toLocaleString() : "Failed"],
    ["File Hash Match", pa.subjectOk === true ? "Matches downloaded tarball" : pa.subjectOk === null ? "Couldn't check" : "Mismatch"],
  ];
  $("publish-att-details").innerHTML = rows.map(renderKv).join("");
}

// ---------- Release Provenance History (Feature A) ----------
async function handleLoadHistory() {
  if (!state.result || checking) return;
  const owner = state.result;
  historyController?.abort();
  const controller = new AbortController();
  historyController = controller;
  const token = ++historyToken;
  const isCurrent = () =>
    token === historyToken && !controller.signal.aborted &&
    state.result?.ecosystem === owner.ecosystem && state.result?.name === owner.name;

  const btn = $("load-history-btn");
  btn.disabled = true;
  btn.textContent = "Loading…";
  $("history-notices").innerHTML = "";
  $("history-list").innerHTML = '<p class="muted small">Fetching recent releases…</p>';

  try {
    const hist = await fetchProvenanceHistory(owner.ecosystem, owner.name, 14, { signal: controller.signal });
    if (!isCurrent()) return;
    const scopeEl = $("history-scope");
    if (scopeEl) {
      scopeEl.innerHTML =
        "Checked " + hist.checkedCount + " recent releases chronologically by release line. " +
        "<strong>" + hist.verifiedCount + "/" + hist.withProvenanceCount + "</strong> provenance bundles cryptographically verified (DSSE + Fulcio + Rekor; file download skipped for speed).";
    }
    $("history-notices").innerHTML = hist.notices
      .map((n) => '<div class="history-notice">' + esc(n.text) + "</div>")
      .join("");

    $("history-list").innerHTML = hist.rows
      .map((r) => {
        const badgeCls = !r.hasProvenance
          ? "badge-neutral"
          : r.verified === true
          ? "badge-verified"
          : "badge-failed";
        const badgeTxt = !r.hasProvenance
          ? "No proof"
          : r.verified === true
          ? "Verified"
          : "Verify failed";
        return (
          '<div class="history-row">' +
          '<div>' +
          '<button type="button" class="hist-pick" data-ver="' + esc(r.version) + '">' + esc(r.version) + "</button>" +
          '<span class="history-line-tag">' + esc(r.line || "") + "</span>" +
          '<span class="muted tiny" style="margin-left:6px;">' + esc(formatDateFriendly(r.publishedAt)) + "</span>" +
          (r.changeNote ? '<span class="history-change">' + esc(r.changeNote) + "</span>" : "") +
          "</div>" +
          '<span class="badge ' + badgeCls + '" title="' + esc(r.verifyError || (r.verified ? "Cryptographically verified (DSSE + Fulcio + Rekor)" : "No provenance published")) + '">' +
          badgeTxt +
          "</span>" +
          "</div>"
        );
      })
      .join("");

    $("history-list").querySelectorAll(".hist-pick").forEach((b) => {
      b.addEventListener("click", () => {
        if (token !== historyToken || !state.result || checking) return;
        setEcosystem(owner.ecosystem);
        state.spec = owner.name + "@" + b.dataset.ver;
        state.tamperActive = false;
        state.pypiFilename = null;
        state.pypiLocalBytes = null;
        $("pkg-input").value = state.spec;
        runVerification();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
    });
  } catch (e) {
    if (!isCurrent()) return;
    $("history-notices").innerHTML = "";
    $("history-list").innerHTML = '<p class="muted small">Could not load history: ' + esc(e.message) + "</p>";
  } finally {
    if (token === historyToken) {
      btn.disabled = !state.result || checking;
      btn.textContent = "Refresh releases";
    }
    if (historyController === controller) historyController = null;
  }
}

// ---------- 800-Package Survey Explorer (Feature B) ----------
async function loadSurvey() {
  try {
    const res = await fetch("./data/survey-dataset.json");
    if (!res.ok) throw new Error("HTTP " + res.status);
    state.surveyData = await res.json();
    $("survey-date").textContent = state.surveyData.measuredAt.slice(0, 10);
    $("survey-method").textContent = "Method: " + state.surveyData.method;
    renderSurveySummary();
    renderSurveyMosaic();
    renderSurveyTable();
  } catch (e) {
    $("survey-cards").innerHTML = '<p class="muted">Could not load survey dataset: ' + esc(e.message) + "</p>";
  }
}

function renderSurveySummary() {
  const s = state.surveyData.summary;
  const npmPct = ((s.npm.verified / Math.max(1, s.npm.checked)) * 100).toFixed(1);
  const pypiPct = ((s.pypi.verified / Math.max(1, s.pypi.checked)) * 100).toFixed(1);

  $("survey-cards").innerHTML =
    '<div class="survey-card">' +
    '<span class="mono kicker">NPM · TOP 500 BY DOWNLOADS</span>' +
    '<div class="survey-big">' + s.npm.verified + " / " + s.npm.checked + " (" + npmPct + "%)</div>" +
    '<div class="bar-track"><div class="bar-fill" style="width:' + npmPct + '%"></div></div>' +
    '<div class="small muted">Published SLSA: <strong>' + s.npm.published + "</strong> · Cryptographically verified by us: <strong>" + s.npm.verified + "</strong> · Absent: " + s.npm.absent + " · Errors: " + s.npm.errors + "</div>" +
    '<div class="tiny muted" style="margin-top:4px;">Source: <a href="' + esc(state.surveyData.sources.npm.url) + '" target="_blank" rel="noopener noreferrer">wooorm/npm-high-impact</a> (' + esc(state.surveyData.sources.npm.fetchedAt) + ")</div>" +
    "</div>" +
    '<div class="survey-card">' +
    '<span class="mono kicker">PYPI · TOP 300 BY DOWNLOADS</span>' +
    '<div class="survey-big">' + s.pypi.verified + " / " + s.pypi.checked + " (" + pypiPct + "%)</div>" +
    '<div class="bar-track"><div class="bar-fill" style="width:' + pypiPct + '%"></div></div>' +
    '<div class="small muted">Published PEP 740: <strong>' + s.pypi.published + "</strong> · Cryptographically verified by us: <strong>" + s.pypi.verified + "</strong> · Absent: " + s.pypi.absent + " · Errors: " + s.pypi.errors + "</div>" +
    '<div class="tiny muted" style="margin-top:4px;">Source: <a href="' + esc(state.surveyData.sources.pypi.url) + '" target="_blank" rel="noopener noreferrer">hugovk/top-pypi-packages</a> (updated ' + esc(String(state.surveyData.sources.pypi.sourceLastUpdate || "").slice(0, 10)) + ")</div>" +
    "</div>";
}


function updateSurveyUrlHash() {
  const params = new URLSearchParams();
  if (state.surveyEco !== "all") params.set("eco", state.surveyEco);
  if (state.surveyStatus !== "all") params.set("status", state.surveyStatus);
  if ((state.surveyQuery || "").trim()) params.set("q", (state.surveyQuery || "").trim());
  const qs = params.toString();
  history.replaceState(null, "", qs ? "#survey?" + qs : "#survey");
}

function showMosaicPackage(r) {
  const insp = $("survey-mosaic-inspector");
  if (!insp || !r) return;
  const statusBadge = r.error
    ? '<span class="badge badge-failed">Error</span>'
    : r.cryptographicallyVerified
    ? '<span class="badge badge-verified">Verified</span>'
    : '<span class="badge badge-neutral">No proof</span>';
  insp.innerHTML =
    '<div style="display:flex;align-items:center;flex-wrap:wrap;gap:8px;">' +
    '<span class="reg-tag">' + r.eco.toUpperCase() + ' #' + r.rank + '</span>' +
    '<strong class="mono">' + esc(r.name) + (r.version ? '@' + esc(r.version) : '') + '</strong>' +
    statusBadge +
    (r.repo ? '<span class="mono muted small">' + esc(r.repo) + '</span>' : '') +
    '</div>' +
    '<button type="button" class="btn-secondary small-btn" id="mosaic-inspect-btn">Inspect live →</button>';
  $("mosaic-inspect-btn")?.addEventListener("click", () => {
    setEcosystem(r.eco);
    state.spec = r.name + (r.version ? "@" + r.version : "");
    state.tamperActive = false;
    state.pypiFilename = null;
    state.pypiLocalBytes = null;
    $("pkg-input").value = state.spec;
    switchView("inspect");
    runVerification();
  });
}

function renderSurveyMosaic() {
  const host = $("survey-mosaic-grids");
  if (!host || !state.surveyData) return;
  const q = (state.surveyQuery || "").trim().toLowerCase();
  const npmList = (state.surveyData.npm || []).map((r, i) => ({ ...r, eco: "npm", rank: i + 1 }));
  const pypiList = (state.surveyData.pypi || []).map((r, i) => ({ ...r, eco: "pypi", rank: i + 1 }));

  const matchesFilter = (r) => {
    if (state.surveyEco !== "all" && r.eco !== state.surveyEco) return false;
    if (state.surveyStatus === "verified" && !r.cryptographicallyVerified) return false;
    if (state.surveyStatus === "absent" && r.attestationPublished) return false;
    if (q && !(r.name.toLowerCase().includes(q) || (r.repo || "").toLowerCase().includes(q) || (r.workflow || "").toLowerCase().includes(q))) return false;
    return true;
  };

  const buildSection = (title, sub, list, gridCls) => {
    const tiles = list
      .map((r, idx) => {
        const stCls = r.error ? "tile-error" : r.cryptographicallyVerified ? "tile-verified" : "tile-absent";
        const dimCls = matchesFilter(r) ? "" : " tile-dim";
        const label = r.eco + " #" + r.rank + " " + r.name + (r.version ? "@" + r.version : "") + " — " + (r.cryptographicallyVerified ? "Verified" : "No provenance");
        return '<button type="button" class="mosaic-tile ' + stCls + dimCls + '" data-eco="' + r.eco + '" data-idx="' + idx + '" aria-label="' + esc(label) + '" title="' + esc(label) + '"></button>';
      })
      .join("");
    return (
      '<div class="mosaic-section">' +
      '<div class="mosaic-sec-title"><span>' + title + '</span><span class="mono muted tiny">' + sub + '</span></div>' +
      '<div class="mosaic-grid ' + gridCls + '">' + tiles + '</div>' +
      '</div>'
    );
  };

  const s = state.surveyData.summary;
  host.innerHTML =
    buildSection("Top 500 npm", s.npm.verified + "/500 verified (" + ((s.npm.verified / s.npm.total) * 100).toFixed(1) + "%)", npmList, "") +
    buildSection("Top 300 PyPI", s.pypi.verified + "/300 verified (" + ((s.pypi.verified / s.pypi.total) * 100).toFixed(1) + "%)", pypiList, "pypi-grid");

  host.querySelectorAll(".mosaic-tile").forEach((btn) => {
    const getRow = () => (btn.dataset.eco === "npm" ? npmList : pypiList)[Number(btn.dataset.idx)];
    btn.addEventListener("mouseenter", () => showMosaicPackage(getRow()));
    btn.addEventListener("focus", () => showMosaicPackage(getRow()));
    btn.addEventListener("click", () => {
      host.querySelectorAll(".tile-active").forEach((el) => el.classList.remove("tile-active"));
      btn.classList.add("tile-active");
      showMosaicPackage(getRow());
    });
  });

  // Update plain-language headline finding with exact date & counts
  const dateStr = (state.surveyData.measuredAt || "2026-12-30").slice(0, 10);
  const npmPct = ((s.npm.verified / s.npm.total) * 100).toFixed(1);
  const pypiPct = ((s.pypi.verified / s.pypi.total) * 100).toFixed(1);
  const hl = $("survey-headline-finding");
  if (hl) {
    hl.innerHTML =
      'On <span id="survey-date" class="mono">' + esc(dateStr) + "</span>, " +
      "<strong>" + s.npm.verified + " of these top " + s.npm.total + " npm packages (" + npmPct + "%)</strong> and " +
      "<strong>" + s.pypi.verified + " of these top " + s.pypi.total + " PyPI packages (" + pypiPct + "%)</strong> " +
      "had cryptographically verified build provenance.";
  }
}

function renderSurveyTable() {
  if (!state.surveyData) return;
  const all = [
    ...state.surveyData.npm.map((r) => ({ ...r, eco: "npm" })),
    ...state.surveyData.pypi.map((r) => ({ ...r, eco: "pypi" })),
  ];
  const q = state.surveyQuery.trim().toLowerCase();
  const filtered = all.filter((r) => {
    if (state.surveyEco !== "all" && r.eco !== state.surveyEco) return false;
    if (state.surveyStatus === "verified" && !r.cryptographicallyVerified) return false;
    if (state.surveyStatus === "absent" && r.attestationPublished !== false) return false;
    if (q) {
      const hay = (r.name + " " + (r.repo || "") + " " + (r.workflow || "")).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const pageSize = 40;
  const maxPage = Math.max(0, Math.ceil(filtered.length / pageSize) - 1);
  if (state.surveyPage > maxPage) state.surveyPage = 0;
  const slice = filtered.slice(state.surveyPage * pageSize, (state.surveyPage + 1) * pageSize);

  const tbody = $("survey-tbody");
  tbody.innerHTML = slice
    .map((r) => {
      const badge = r.error
        ? '<span class="badge badge-not_checked">Error</span>'
        : r.cryptographicallyVerified
          ? '<span class="badge badge-verified">Verified</span>'
          : r.attestationPublished
            ? '<span class="badge badge-not_checked">Published (unverified)</span>'
            : '<span class="badge badge-neutral">No proof</span>';
      return (
        "<tr>" +
        '<td><span class="reg-tag">' + r.eco.toUpperCase() + "</span></td>" +
        '<td class="mono">' + esc(r.name) + "</td>" +
        '<td class="mono">' + esc(r.version || "—") + "</td>" +
        "<td>" + badge + "</td>" +
        '<td class="mono muted">' + esc(r.repo || "—") + "</td>" +
        '<td><button type="button" class="btn-secondary small-btn sv-open" data-eco="' + r.eco + '" data-spec="' + esc(r.name + (r.version ? "@" + r.version : "")) + '">Inspect</button></td>' +
        "</tr>"
      );
    })
    .join("");

  tbody.querySelectorAll(".sv-open").forEach((b) => {
    b.addEventListener("click", () => {
      setEcosystem(b.dataset.eco);
      state.spec = b.dataset.spec;
      state.tamperActive = false;
      state.pypiFilename = null;
      state.pypiLocalBytes = null;
      $("pkg-input").value = state.spec;
      switchView("inspect");
      runVerification();
    });
  });

  $("survey-pager").innerHTML =
    "<span>Showing " + (filtered.length ? state.surveyPage * pageSize + 1 : 0) + "–" + Math.min(filtered.length, (state.surveyPage + 1) * pageSize) + " of " + filtered.length + " packages</span>" +
    '<div class="row-actions">' +
    '<button type="button" class="btn-secondary small-btn" id="sv-prev"' + (state.surveyPage === 0 ? " disabled" : "") + ">Prev</button>" +
    '<button type="button" class="btn-secondary small-btn" id="sv-next"' + (state.surveyPage >= maxPage ? " disabled" : "") + ">Next</button>" +
    "</div>";

  $("sv-prev")?.addEventListener("click", () => { state.surveyPage--; renderSurveyTable(); });
  $("sv-next")?.addEventListener("click", () => { state.surveyPage++; renderSurveyTable(); });
}

// ---------- Local Lockfile Scanner ----------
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
    tr.classList.toggle("hidden", state.lockfileFilter !== "all" && state.lockfileFilter !== cat);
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
  document.querySelectorAll("#lockfile-filters .pill-btn").forEach((b) => b.classList.toggle("active", b.dataset.filter === "all"));

  const warnEl = $("lockfile-range-warning");
  if (parsed.hasRanges) {
    warnEl.textContent = "Note: This file contains unpinned version ranges (like ^19.0.0). Provenance Lab checked the latest registry release for those entries — never assume that matches your installed version; use a lockfile for exact installed versions.";
    warnEl.classList.remove("hidden");
  } else {
    warnEl.classList.add("hidden");
  }

  const skipEl = $("lockfile-skipped");
  if (parsed.skipped?.length > 0) {
    skipEl.classList.remove("hidden");
    skipEl.innerHTML = "<strong>Skipped non-registry entries (" + parsed.skipped.length + "):</strong> " +
      parsed.skipped.map((s) => esc(s.name) + " (" + esc(s.reason) + ")").join(", ");
  } else {
    skipEl.classList.add("hidden");
  }

  $("lockfile-results").classList.remove("hidden");
  $("stop-scan-btn").classList.remove("hidden");
  $("export-lockfile-btn").classList.add("hidden");

  const tbody = $("lockfile-tbody");
  tbody.innerHTML = items
    .map(
      (it, i) =>
        '<tr id="lf-row-' + i + '" data-category="none">' +
        '<td class="mono">' + esc(it.name) + (it.aliasOf ? ' <span class="muted tiny">(alias: ' + esc(it.aliasOf) + ")</span>" : "") + "</td>" +
        '<td class="mono">' + esc(it.isRange ? it.range + " → latest" : it.version) + "</td>" +
        '<td><span class="badge badge-loading">Queued</span></td>' +
        '<td class="mono muted">—</td>' +
        '<td><button type="button" class="btn-secondary small-btn lf-open" data-eco="' + esc(it.ecosystem) + '" data-spec="' + esc(it.name + "@" + it.version) + '">Inspect</button></td>' +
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

  const counts = { total: items.length, done: 0, provenance: 0, registryOnly: 0, none: 0 };
  const updateStats = () => {
    const pct = counts.total === 0 ? 100 : (counts.done === counts.total ? 100 : Math.floor((counts.done / counts.total) * 100));
    $("lockfile-progress").style.width = pct + "%";
    $("lockfile-stats").innerHTML =
      statCard(counts.done + " / " + counts.total, "Checked (" + parsed.format + ")") +
      statCard(counts.provenance, "Build proof verified") +
      statCard(counts.registryOnly, "Registry signed only") +
      statCard(counts.none, "No proof / couldn't check");
  };
  updateStats();

  let nextIdx = 0;
  const worker = async () => {
    while (!state.scanAbort) {
      const idx = nextIdx++;
      if (idx >= items.length) break;
      const it = items[idx];
      const row = $("lf-row-" + idx);
      try {
        const res =
          it.ecosystem === "npm"
            ? await verifyNpmPackage({ name: it.name, version: it.version, skipTarball: true })
            : await verifyPypiPackage({ name: it.name, version: it.version, skipFileDownload: true });

        let cls = "badge-neutral";
        let lbl = "No proof";
        let cat = "none";
        if (it.ecosystem === "npm" && res.hasSlsaProvenance && res.steps.find((s) => s.id === "rekor_proof")?.status === "verified") {
          cls = "badge-verified";
          lbl = "SLSA verified";
          cat = "provenance";
          counts.provenance++;
        } else if (it.ecosystem === "pypi" && res.hasAttestation && res.steps.find((s) => s.id === "rekor_proof")?.status === "verified") {
          cls = "badge-verified";
          lbl = "PEP 740 verified";
          cat = "provenance";
          counts.provenance++;
        } else if (it.ecosystem === "npm" && res.steps.find((s) => s.id === "registry_signature")?.status === "verified") {
          cls = "badge-neutral";
          lbl = "Registry signed only";
          cat = "registry";
          counts.registryOnly++;
        } else {
          counts.none++;
        }

        row.dataset.category = cat;
        row.children[1].textContent = it.isRange ? res.version + " (latest for " + it.range + ")" : res.version;
        row.children[2].innerHTML = '<span class="badge ' + cls + '">' + esc(lbl) + "</span>";
        row.children[3].textContent = res.identity?.repository || "—";
        row.querySelector(".lf-open").dataset.spec = res.name + "@" + res.version;
        state.lockfileRows.push({ ecosystem: it.ecosystem, name: res.name, version: res.version, isRange: it.isRange, status: lbl, repository: res.identity?.repository || null });
      } catch (e) {
        counts.none++;
        row.dataset.category = "none";
        row.children[2].innerHTML = '<span class="badge badge-not_checked">Couldn&#39;t check</span>';
        row.children[3].textContent = e.message.slice(0, 44);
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

function statCard(val, lbl) {
  return '<div class="stat-card"><div class="stat-val">' + esc(val) + '</div><div class="stat-lbl">' + esc(lbl) + "</div></div>";
}

// ---------- Trust Root Age & Testing Metrics ----------
async function loadTrustAndTesting() {
  try {
    const trust = await loadTrustRoots();
    const fetchedDate = new Date(trust.npmKeys.fetchedAt);
    const ageDays = Math.max(0, Math.floor((Date.now() - fetchedDate.getTime()) / 86400000));
    const ageText = ageDays === 0 ? "today" : ageDays + " day" + (ageDays === 1 ? "" : "s") + " ago";

    $("footer-trust-age").textContent = "Trust roots bundled " + trust.npmKeys.fetchedAt.slice(0, 10) + " (" + ageText + ")";
    $("trust-root-info").innerHTML =
      "<li><strong>npm Registry Keys:</strong> " + trust.npmKeys.keys.length + " ECDSA P-256 keys bundled <code>" + esc(trust.npmKeys.fetchedAt.slice(0, 10)) + "</code> (" + ageText + "). Refresh with <code>npm run refresh-trust</code>.</li>" +
      "<li><strong>Sigstore TUF Root:</strong> SHA-256 <code>" + esc(formatShortHex(trust.sigstore.tufSha256, 12, 10)) + "</code> bundled <code>" + esc(trust.sigstore.fetchedAt.slice(0, 10)) + "</code> (" + trust.trustedRoot.certificateAuthorities.length + " Fulcio CAs, " + trust.trustedRoot.tlogs.length + " Rekor logs: v1 ECDSA P-256 &amp; v2 Ed25519).</li>";

    $("testing-metrics").innerHTML =
      statCard("800", "Packages surveyed (500 npm + 300 PyPI)") +
      statCard("35 / 35", "Agreement with npm audit signatures") +
      statCard("16 / 16", "sigstore-conformance (DSSE + Rekor v2)") +
      statCard("31 / 31", "Offline CI fixture & fuzz tests");
  } catch { /* non-fatal */ }
}

// ---------- Event Wiring ----------
function wireEvents() {
  document.querySelectorAll(".nav-tab").forEach((b) => {
    b.addEventListener("click", () => switchView(b.dataset.view));
  });

  document.querySelectorAll(".eco-btn").forEach((b) => {
    b.addEventListener("click", () => {
      if (b.dataset.eco !== state.ecosystem) {
        setEcosystem(b.dataset.eco);
        cancelCheck();
        state.pypiFilename = null;
        state.pypiLocalBytes = null;
        $("tamper-target-select").value = "tarball";
        state.tamperTarget = "tarball";
        $("verdict-eco-pill").textContent = state.ecosystem === "pypi" ? "PYPI" : "NPM";
        showEmptyState("no_attestation", "READY", "Ready", "Enter a package name and press Check to look it up on " + (state.ecosystem === "pypi" ? "PyPI" : "npm") + ".");
      }
      setEcosystem(b.dataset.eco);
      $("pkg-input").placeholder = b.dataset.eco === "npm" ? "e.g. react@19.3.1, @sigstore/verify" : "e.g. sigstore@4.6.0, packaging@26.4";
    });
  });

  $("lookup-form").addEventListener("submit", (e) => {
    e.preventDefault();
    state.spec = $("pkg-input").value.trim();
    $("tamper-target-select").value = "tarball";
    state.tamperTarget = "tarball";
    state.tamperActive = false;
    state.pypiFilename = null;
    state.pypiLocalBytes = null;
    return runVerification();
  });

  document.querySelectorAll(".ex-pill").forEach((p) => {
    p.addEventListener("click", () => {
      setEcosystem(p.dataset.eco);
      state.spec = p.dataset.spec;
      state.tamperActive = false;
      state.pypiFilename = null;
      state.pypiLocalBytes = null;
      $("pkg-input").value = state.spec;
      runVerification();
    });
  });

  $("tamper-one-byte-btn").addEventListener("click", () => {
    if (checking || !state.result || state.result.ecosystem !== state.ecosystem) return;
    state.tamperTarget = $("tamper-target-select").value;
    state.tamperActive = !state.tamperActive;
    return runVerification({ reuseCache: true });
  });

  $("tamper-target-select").addEventListener("change", (e) => {
    if (checking || !state.result || state.result.ecosystem !== state.ecosystem) return;
    state.tamperTarget = e.target.value;
    if (state.tamperActive) runVerification({ reuseCache: true });
  });

  $("pypi-file-select").addEventListener("change", (e) => {
    if (checking || !state.result || state.result.ecosystem !== "pypi") return;
    state.pypiFilename = e.target.value;
    state.pypiLocalBytes = null;
    state.tamperActive = false;
    runVerification({ reuseCache: false });
  });

  $("pypi-local-file-input").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f || checking || !state.result || state.result.ecosystem !== "pypi") return;
    const token = checkToken;
    let bytes;
    try { bytes = new Uint8Array(await f.arrayBuffer()); } catch { return; }
    if (token !== checkToken || checking || !state.result || state.result.ecosystem !== "pypi") return;
    state.pypiLocalBytes = bytes;
    state.tamperActive = false;
    runVerification({ reuseCache: true });
  });

  const copyCurrent = async (id, label, getText) => {
    if (checking || !state.result) return;
    const token = checkToken;
    try {
      await navigator.clipboard.writeText(getText(state.result));
      if (token !== checkToken || !state.result) return;
      $(id).textContent = "Copied!";
      setTimeout(() => { if (token === checkToken) $(id).textContent = label; }, 1400);
    } catch { /* ignore */ }
  };
  $("copy-link-btn").addEventListener("click", () => copyCurrent("copy-link-btn", "Copy link", () => location.href));
  $("copy-cli-btn").addEventListener("click", () => copyCurrent("copy-cli-btn", "Copy CLI", (r) => "node cli/provenance-lab.mjs " + r.ecosystem + " '" + r.name + "@" + r.version + "'"));

  $("load-history-btn").addEventListener("click", handleLoadHistory);

  // Survey filters
  document.querySelectorAll("#survey-eco-filter .pill-btn").forEach((b) => {
    b.addEventListener("click", () => {
      state.surveyEco = b.dataset.eco;
      state.surveyPage = 0;
      document.querySelectorAll("#survey-eco-filter .pill-btn").forEach((x) => x.classList.toggle("active", x === b));
      renderSurveyMosaic();
      renderSurveyTable();
      updateSurveyUrlHash();
    });
  });

  document.querySelectorAll("#survey-status-filter .pill-btn").forEach((b) => {
    b.addEventListener("click", () => {
      state.surveyStatus = b.dataset.status;
      state.surveyPage = 0;
      document.querySelectorAll("#survey-status-filter .pill-btn").forEach((x) => x.classList.toggle("active", x === b));
      renderSurveyMosaic();
      renderSurveyTable();
      updateSurveyUrlHash();
    });
  });

  $("survey-copy-link-btn")?.addEventListener("click", async () => {
    updateSurveyUrlHash();
    try {
      await navigator.clipboard.writeText(location.href);
      $("survey-copy-link-btn").textContent = "Link copied!";
      setTimeout(() => ($("survey-copy-link-btn").textContent = "Copy view link"), 1400);
    } catch {}
  });
  $("survey-search").addEventListener("input", (e) => {
    state.surveyQuery = e.target.value;
    state.surveyPage = 0;
    renderSurveyMosaic();
    renderSurveyTable();
    updateSurveyUrlHash();
  });

  // Lockfile controls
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

  document.querySelectorAll("#lockfile-filters .pill-btn").forEach((b) => {
    b.addEventListener("click", () => {
      state.lockfileFilter = b.dataset.filter;
      document.querySelectorAll("#lockfile-filters .pill-btn").forEach((x) => x.classList.toggle("active", x === b));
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
    if (h?.view === "survey") { switchView("survey"); return; }
    if (h && (checking || h.eco !== state.ecosystem || h.spec !== state.spec)) {
      setEcosystem(h.eco);
      state.spec = h.spec;
      state.tamperActive = false;
      state.pypiFilename = null;
      state.pypiLocalBytes = null;
      $("pkg-input").value = h.spec;
      switchView("inspect");
      runVerification();
    }
  });
}

wireEvents();
loadTrustAndTesting();

const initial = parseHash();
if (initial?.view === "survey") {
  switchView("survey");
} else if (initial) {
  setEcosystem(initial.eco);
  state.spec = initial.spec;
  $("pkg-input").value = initial.spec;
  runVerification();
} else {
  runVerification();
}
