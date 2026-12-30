// Offline regression tests for clearing results, input validation and overlapping checks.
// Runs the real web/app.js against committed fixtures in an in-memory DOM.
import assert from "node:assert/strict";
import fs from "node:fs";
import { createDocument } from "./helpers/mini-dom.mjs";
import { parsePackageSpec } from "../web/core/validate-package.js";

const readJson = (name) => JSON.parse(fs.readFileSync(new URL("./fixtures/" + name, import.meta.url), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function registerLookupTests(test) {
  const react = readJson("npm-react-19.3.1.json");
  const lodash = readJson("npm-lodash-4.18.1.json");
  const pypi = readJson("pypi-sigstore-4.6.0.json");
  const doc = createDocument(fs.readFileSync(new URL("../web/index.html", import.meta.url), "utf8"));
  const $ = (id) => doc.getElementById(id);
  const windowEl = createDocument("<div></div>");
  const clipboard = [];
  const requests = [];
  let gates = [];
  let activeRequests = 0;

  const location = { hash: "#npm/react@19.3.1", pathname: "/", search: "", origin: "http://localhost" };
  Object.defineProperty(location, "href", { get: () => location.origin + location.pathname + location.search + location.hash });

  function respond(url) {
    const u = new URL(url);
    const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
    const bin = (b64) => new Response(Buffer.from(b64, "base64"), { status: 200 });
    const path = decodeURIComponent(u.pathname);
    if (path.includes("offline-pkg")) throw new TypeError("Failed to fetch");
    if (path.includes("server-error-pkg")) return json({}, 503);
    if (u.hostname === "registry.npmjs.org") {
      for (const f of [react, lodash]) {
        const n = f.meta.name, v = f.meta.version;
        if (url === f.meta.dist.tarball) return bin(f.tarballB64);
        if (path === "/" + n + "/" + v || path === "/" + n + "/latest") return json(f.meta);
        if (path === "/" + n) return json({ time: { [v]: "2026-10-14T00:00:00Z" }, versions: { [v]: f.meta } });
        if (path === "/-/npm/v1/attestations/" + n + "@" + v) return f.attestations ? json(f.attestations) : json({}, 404);
      }
    }
    if (u.hostname === "pypi.org") {
      if (path === "/pypi/sigstore/4.6.0/json" || path === "/pypi/sigstore/json") {
        return json({ ...pypi.meta, releases: { "4.6.0": pypi.meta.urls.map((f) => ({ ...f, upload_time_iso_8601: "2026-10-14T00:00:00Z" })) } });
      }
      if (path.startsWith("/integrity/sigstore/")) return json(pypi.provenance);
    }
    if (u.hostname === "files.pythonhosted.org") return bin(pypi.fileB64);
    return json({}, 404);
  }

  async function mockFetch(input, options = {}) {
    const url = String(input);
    if (url.startsWith("file:")) return new Response(fs.readFileSync(new URL(url)), { status: 200 });
    if (!/^https?:/.test(url)) {
      if (url.includes("survey-dataset")) return new Response(fs.readFileSync(new URL("../web/data/survey-dataset.json", import.meta.url)));
      throw new Error("Unexpected test URL: " + url);
    }
    const rec = { url, signal: options.signal || null };
    requests.push(rec);
    activeRequests++;
    try {
      const gate = gates.find((g) => g.match(url));
      if (gate) {
        gate.started++;
        if (!gate.ignoreAbort && options.signal) {
          await new Promise((resolve, reject) => {
            const onAbort = () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
            if (options.signal.aborted) onAbort();
            else options.signal.addEventListener("abort", onAbort, { once: true });
            gate.promise.then(resolve);
          });
        } else {
          await gate.promise;
        }
      }
      return respond(url);
    } finally {
      activeRequests--;
    }
  }

  function hold(match, { ignoreAbort = true } = {}) {
    let release;
    const g = { match: typeof match === "string" ? (url) => decodeURIComponent(url).includes(match) : match, ignoreAbort, started: 0 };
    g.promise = new Promise((r) => { release = r; });
    g.release = () => {
      gates = gates.filter((x) => x !== g);
      release();
    };
    gates.push(g);
    return g;
  }

  globalThis.document = doc;
  globalThis.window = { addEventListener: (...a) => windowEl.addEventListener(...a), scrollTo() {} };
  globalThis.location = location;
  globalThis.history = {
    replaceState(_a, _b, target) {
      const i = String(target).indexOf("#");
      location.hash = i === -1 ? "" : String(target).slice(i);
    },
  };
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: { clipboard: { writeText: async (text) => { clipboard.push(text); } } },
  });
  const previousFetch = globalThis.fetch;
  globalThis.fetch = mockFetch;

  const pending = new Set();
  function track(promises) {
    for (const p of promises) {
      if (p && typeof p.then === "function") {
        pending.add(p);
        p.finally(() => pending.delete(p)).catch(() => {});
      }
    }
    return promises;
  }
  function submit(eco, spec) {
    if (!doc.querySelectorAll(".eco-btn").find((b) => b.dataset.eco === eco).classList.contains("active")) switchEco(eco);
    $("pkg-input").value = spec;
    return Promise.all(track($("lookup-form").dispatch("submit")));
  }
  function switchEco(eco) {
    const b = doc.querySelectorAll(".eco-btn").find((x) => x.dataset.eco === eco);
    track(b.dispatch("click"));
  }
  function click(id) { return Promise.all(track($(id).dispatch("click"))); }
  async function until(fn, label = "condition") {
    const start = Date.now();
    while (!fn()) {
      if (Date.now() - start > 5000) throw new Error("Timed out waiting for " + label + "; stamp=" + $("stamp-word").textContent + "; title=" + $("verdict-pkg-title").textContent);
      await sleep(5);
    }
  }
  async function settle() { await sleep(25); }

  const states = {
    verified: { eco: "npm", spec: "react@19.3.1", word: "Verified", markers: ["react", "61aa00df82", "19.3.1"] },
    noProof: { eco: "npm", spec: "lodash@4.18.1", word: "No proof", markers: ["lodash", "4.18.1"] },
    notFound: { eco: "npm", spec: "missing-pkg-zz91827", word: "Not found", markers: ["missing-pkg-zz91827"] },
    offline: { eco: "npm", spec: "offline-pkg-zz91827", word: "Couldn't check", markers: ["offline-pkg-zz91827"] },
    broken: { eco: "pypi", spec: "sigstore@4.6.0", word: "Broken", markers: ["sigstore-python", "sigstore@4.6.0", "pypi.org/project/sigstore", "4.6.0"], tamper: true },
  };
  const isResult = (k) => k === "verified" || k === "noProof" || k === "broken";

  function resultSnapshot() {
    // Include hidden elements so stale content cannot survive out of sight.
    const view = $("view-inspect");
    const intro = view.querySelector(".intro-band");
    return view.innerHTML.replace(intro.serialize(), "") + "\nHASH:" + location.hash;
  }
  function assertAbsent(previous, nextLabel) {
    if (!previous) return;
    const snap = resultSnapshot().toLowerCase();
    for (const marker of states[previous].markers) {
      assert.equal(snap.includes(marker.toLowerCase()), false, previous + " -> " + nextLabel + ": previous data remains (" + marker + ")");
    }
  }
  async function assertClearedControls(label) {
    for (const id of ["tamper-one-byte-btn", "tamper-target-select", "copy-link-btn", "copy-cli-btn", "load-history-btn"]) {
      assert.equal($(id).disabled, true, label + ": " + id + " should be disabled");
    }
    for (const id of ["verdict-timing", "plain-links", "repo-comparison-bar", "proof-thread", "detail-body", "detail-step-title", "publish-att-details", "history-list", "history-notices", "hex-microscope", "pypi-file-select"]) {
      assert.equal($(id).innerHTML, "", label + ": " + id + " should be empty");
    }
    assert.equal($("registry-ext-link").getAttribute("href"), null, label + ": registry link");
    assert.equal(location.hash, "", label + ": URL hash");
    clipboard.length = 0;
    await click("copy-link-btn");
    await click("copy-cli-btn");
    assert.deepEqual(clipboard, [], label + ": copying must do nothing");
  }
  async function go(key, { history = false } = {}) {
    const s = states[key];
    await submit(s.eco, s.spec);
    if (s.tamper) {
      $("tamper-target-select").value = "tarball";
      await click("tamper-one-byte-btn");
    }
    assert.equal($("stamp-word").textContent, s.word, key + ": " + $("plain-answer").textContent);
    if (history && isResult(key)) {
      await click("load-history-btn");
      assert.ok($("history-list").querySelectorAll(".hist-pick").length > 0, key + ": history loaded");
    }
  }

  try {
    await import("../web/app.js");
    await until(() => $("stamp-word").textContent === "Verified", "initial load");

    await test("lookup UI: every transition clears the previous package, including loading states", async () => {
      let count = 0;
      for (const from of Object.keys(states)) {
        for (const to of Object.keys(states)) {
          if (from === to) continue;
          await go(from, { history: true });

          // Hold the destination request to inspect the loading state.
          const dest = states[to];
          const name = dest.spec.split("@")[0];
          const gate = hold((url) => {
            const p = decodeURIComponent(new URL(url).pathname);
            return p === "/" + name || p.startsWith("/" + name + "/") || p.startsWith("/pypi/" + name + "/");
          });
          const run = submit(dest.eco, dest.spec);
          await until(() => gate.started > 0, "held " + to);
          assert.equal($("stamp-kicker").textContent, "CHECKING");
          assertAbsent(from, to + " (loading)");
          await assertClearedControls(from + " -> " + to + " (loading)");
          gate.release();
          await run;

          if (dest.tamper) {
            assertAbsent(from, to);
            await click("tamper-one-byte-btn");
          }
          const label = from + " -> " + to;
          assert.equal($("stamp-word").textContent, dest.word, label + ": " + $("plain-answer").textContent);
          assertAbsent(from, to);
          if (isResult(to)) {
            assert.equal($("verdict-pkg-title").textContent, dest.spec, label);
            assert.equal(decodeURIComponent(location.hash), "#" + dest.eco + "/" + dest.spec, label);
            assert.ok($("registry-ext-link").href.includes(name), label);
            clipboard.length = 0;
            await click("copy-cli-btn");
            assert.ok(clipboard[0]?.includes(dest.spec), label + ": copied CLI");
          } else {
            await assertClearedControls(label);
            assert.equal($("verdict-pkg-title").textContent, dest.spec, label);
          }
          if (to === "noProof") {
            assert.equal($("repo-comparison-bar").innerHTML, "", label);
            assert.equal($("publish-att-box").classList.contains("hidden"), true, label);
          }
          count++;
        }
      }
      assert.equal(count, 20);
    });

    await test("lookup UI: invalid npm and PyPI input sends no request; network errors say couldn't check", async () => {
      await go("verified", { history: true });
      const invalid = [
        "<img src=x onerror=alert(1)>", "", "   ", "two words", "react\n<script>",
        "../react", "react/../../x", "@babel", "@/core", "@babel/core/extra",
      ];
      for (const eco of ["npm", "pypi"]) {
        for (const value of invalid) {
          const before = requests.length;
          await submit(eco, value);
          assert.equal(requests.length, before, eco + " invalid input sent a request: " + JSON.stringify(value));
          assert.ok($("plain-answer").textContent.startsWith("That is not a valid package name"), $("plain-answer").textContent);
          assert.equal($("stamp-word").textContent, "Invalid name");
          assert.equal($("view-inspect").querySelectorAll("img").length, 0);
          await assertClearedControls("invalid " + eco);
          assertAbsent("verified", "invalid");
        }
        for (const value of ["react@", "react@^19.0.0", "react@1.0.0/evil", "react@<script>"]) {
          const before = requests.length;
          await submit(eco, value);
          assert.equal(requests.length, before, eco + " invalid version sent a request: " + value);
          assert.ok(["Invalid version", "Invalid name"].includes($("stamp-word").textContent));
          await assertClearedControls("invalid version");
        }
        for (const value of ["offline-pkg-zz91827", "server-error-pkg"]) {
          await submit(eco, value);
          assert.equal($("stamp-word").textContent, "Couldn't check");
          assert.ok(!$("plain-answer").textContent.includes("Could not find"));
          await assertClearedControls("offline " + eco);
        }
        await submit(eco, "missing-pkg-zz91827");
        assert.equal($("stamp-word").textContent, "Not found");
      }
      assert.deepEqual(parsePackageSpec("npm", "@babel/core@8.1.9"), { name: "@babel/core", version: "8.1.9" });
      assert.deepEqual(parsePackageSpec("npm", "react@20.0.0-rc.1"), { name: "react", version: "20.0.0-rc.1" });
      assert.deepEqual(parsePackageSpec("pypi", "PyYAML==6.0.1"), { name: "PyYAML", version: "6.0.1" });
      assert.deepEqual(parsePackageSpec("pypi", "torch@2.1.0+cpu"), { name: "torch", version: "2.1.0+cpu" });
    });

    await test("lookup UI: delayed checks never overwrite newer checks, in either order or across registries", async () => {
      const pairs = [
        [states.verified, states.noProof],
        [states.noProof, states.verified],
        [states.offline, states.verified],
        [states.verified, states.broken],
        [states.broken, states.verified],
      ];
      for (const [first, second] of pairs) {
        for (const ignoreAbort of [false, true]) {
          const firstName = first.spec.split("@")[0];
          const gate = hold((url) => {
            const p = decodeURIComponent(new URL(url).pathname);
            return p.startsWith("/" + firstName + "/") || p.startsWith("/pypi/" + firstName + "/");
          }, { ignoreAbort });
          const before = requests.length;
          const oldRun = submit(first.eco, first.spec);
          await until(() => gate.started > 0, "old request");
          const oldRequests = requests.slice(before);

          await submit(second.eco, second.spec);
          assert.ok(oldRequests.every((r) => r.signal?.aborted), "older requests must be aborted");
          const expected = second.tamper ? "Verified" : second.word;
          assert.equal($("stamp-word").textContent, expected);
          const snap = resultSnapshot();

          await sleep(10);
          gate.release();
          await oldRun;
          await settle();
          assert.equal(resultSnapshot(), snap, first.spec + " overwrote " + second.spec);
          assert.equal($("verify-btn").disabled, false);
        }
      }

      // The older request finishes first, while the newer one is still loading.
      const gateA = hold("/react/19.3.1");
      const a = submit("npm", "react@19.3.1");
      await until(() => gateA.started > 0, "A");
      const gateB = hold("/lodash/4.18.1");
      const b = submit("npm", "lodash@4.18.1");
      await until(() => gateB.started > 0, "B");
      gateA.release();
      await a;
      await settle();
      assert.equal($("stamp-kicker").textContent, "CHECKING");
      assert.equal($("verdict-pkg-title").textContent, "lodash@4.18.1");
      assertAbsent("verified", "newer loading");
      gateB.release();
      await b;
      assert.equal($("stamp-word").textContent, "No proof");

      // Switching registry alone cancels the in-flight check.
      for (const [from, to] of [[states.verified, "pypi"], [states.broken, "npm"]]) {
        const name = from.spec.split("@")[0];
        const g = hold((url) => new URL(url).pathname === "/" + name + "/19.3.1" || new URL(url).pathname === "/pypi/" + name + "/4.6.0/json");
        const run = submit(from.eco, from.spec);
        await until(() => g.started > 0, "switch request");
        switchEco(to);
        assert.equal($("stamp-word").textContent, "Ready");
        g.release();
        await run;
        await settle();
        assert.equal($("stamp-word").textContent, "Ready");
        await assertClearedControls("registry switch");
        assertAbsent(from.eco === "npm" ? "verified" : "broken", "registry switch");
      }

      // Starting an invalid check also cancels an in-flight valid check.
      const g = hold("/react/19.3.1");
      const run = submit("npm", "react@19.3.1");
      await until(() => g.started > 0, "valid request");
      await submit("npm", "   ");
      g.release();
      await run;
      assert.equal($("stamp-word").textContent, "Invalid name");
      await assertClearedControls("invalid during check");
    });

    await test("lookup UI: delayed attestations, history and tampering cannot overwrite a newer check", async () => {
      // Delay the attestation fetch, which also supplies the publish attestation panel.
      {
        const g = hold((url) => url.includes("/attestations/react"));
        const a = submit("npm", "react@19.3.1");
        await until(() => g.started > 0, "attestation");
        await submit("npm", "lodash@4.18.1");
        const snap = resultSnapshot();
        g.release();
        await a;
        await settle();
        assert.equal(resultSnapshot(), snap);
        assert.equal($("publish-att-box").classList.contains("hidden"), true);
      }

      // History delayed in both orders.
      for (const [first, second] of [["verified", "noProof"], ["noProof", "verified"], ["verified", "broken"]]) {
        await go(first);
        const n = states[first].spec.split("@")[0];
        const g = hold((url) => {
          const p = new URL(url).pathname;
          return p === "/" + n || p === "/pypi/" + n + "/json" || p.includes("/attestations/" + n + "@") || p.startsWith("/integrity/" + n + "/");
        });
        const h = click("load-history-btn");
        await until(() => g.started > 0, "history");
        const historyRequests = requests.filter((r) => r.signal && g.match(r.url));
        const secondState = states[second];
        await submit(secondState.eco, secondState.spec);
        assert.ok(historyRequests.at(-1).signal.aborted, "history request should be aborted");
        await click("load-history-btn");
        const snap = resultSnapshot();
        g.release();
        await h;
        await settle();
        assert.equal(resultSnapshot(), snap, "stale history from " + first + " changed " + second);
      }

      // Tampering during a new check is ignored.
      {
        await go("verified");
        const g = hold("/lodash/4.18.1");
        const b = submit("npm", "lodash@4.18.1");
        await until(() => g.started > 0, "new check");
        await click("tamper-one-byte-btn");
        $("tamper-target-select").value = "certificate";
        track($("tamper-target-select").dispatch("change"));
        assert.equal($("stamp-kicker").textContent, "CHECKING");
        g.release();
        await b;
        await settle();
        assert.equal($("verdict-pkg-title").textContent, "lodash@4.18.1");
        assert.equal($("stamp-word").textContent, "No proof");
        assertAbsent("verified", "tamper during new check");
      }

      // A tamper calculation that finishes after a newer check must be discarded.
      for (const [from, to] of [["verified", "noProof"], ["verified", "notFound"]]) {
        await go(from);
        const subtle = globalThis.crypto.subtle;
        const original = subtle.digest;
        let release;
        const blocked = new Promise((r) => { release = r; });
        let entered = false;
        subtle.digest = async function (...args) {
          if (!entered) {
            entered = true;
            await blocked;
          }
          return original.apply(this, args);
        };
        let tamperRun;
        try {
          tamperRun = click("tamper-one-byte-btn");
          await until(() => entered, "tamper calculation");
          subtle.digest = original;
          await go(to);
          const snap = resultSnapshot();
          release();
          await tamperRun;
          await settle();
          assert.equal(resultSnapshot(), snap, "stale tamper overwrote " + to);
        } finally {
          subtle.digest = original;
          release();
        }
      }
      await settle();
      assert.equal(activeRequests, 0);
    });
  } finally {
    for (const g of [...gates]) g.release();
    globalThis.fetch = previousFetch;
  }
}
