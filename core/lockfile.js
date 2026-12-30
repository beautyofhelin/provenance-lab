import { politeFetch, createRateLimiter } from "./net.js";
// Local browser-side parser for package-lock.json, package.json, and requirements.txt.
// Nothing is uploaded; everything stays in the user's browser.
// Handles aliases, workspaces, git/file/URL dependencies, and version ranges honestly.

export function parseDependencyFile(filename, text) {
  const lower = (filename || "").toLowerCase();
  const trimmed = (text || "").trim();
  if (!trimmed) throw new Error("The file is empty.");

  if (lower.endsWith(".txt") || (!trimmed.startsWith("{") && !trimmed.startsWith("["))) {
    return parseRequirementsTxt(text);
  }

  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    throw new Error("Could not parse JSON file: " + e.message);
  }

  if (json.lockfileVersion || json.packages) {
    return parsePackageLock(json);
  }

  if (json.dependencies || json.devDependencies || json.peerDependencies || json.optionalDependencies) {
    return parsePackageJson(json);
  }

  throw new Error("Unrecognized file format. Drop a package-lock.json, package.json, or requirements.txt.");
}

function parsePackageLock(json) {
  const map = new Map();
  const skipped = [];

  if (json.packages && typeof json.packages === "object") {
    for (const [pkgPath, entry] of Object.entries(json.packages)) {
      if (!pkgPath || pkgPath === "") continue;
      if (entry?.link) {
        skipped.push({ name: entry.name || pkgPath, reason: "Local workspace link (not on npm registry)" });
        continue;
      }
      if (entry?.resolved && /^(git\+|ssh:|file:|https?:\/\/(?!registry\.npmjs\.org))/i.test(entry.resolved)) {
        skipped.push({ name: entry.name || pkgPath, reason: "Git/URL/file dependency (" + entry.resolved.slice(0, 40) + ")" });
        continue;
      }
      if (!entry?.version) continue;
      const idx = pkgPath.lastIndexOf("node_modules/");
      if (idx === -1) continue;
      const pathName = pkgPath.slice(idx + "node_modules/".length);
      // Handle npm aliases: entry.name holds the real registry package name
      const realName = entry.name && entry.name !== pathName ? entry.name : pathName;
      const aliasOf = entry.name && entry.name !== pathName ? pathName : null;
      const key = realName + "@" + entry.version;
      if (!map.has(key)) {
        map.set(key, {
          ecosystem: "npm",
          name: realName,
          aliasOf,
          version: entry.version,
          isRange: false,
          range: null,
          dev: Boolean(entry.dev),
        });
      }
    }
  } else if (json.dependencies && typeof json.dependencies === "object") {
    const walk = (deps) => {
      for (const [name, entry] of Object.entries(deps)) {
        if (!entry?.version) continue;
        if (/^(git|file:|https?:)/i.test(entry.version)) {
          skipped.push({ name, reason: "Non-registry dependency: " + entry.version.slice(0, 40) });
          continue;
        }
        let realName = name;
        let ver = entry.version;
        let aliasOf = null;
        if (ver.startsWith("npm:")) {
          const inner = ver.slice(4);
          const lastAt = inner.lastIndexOf("@");
          if (lastAt > 0) {
            realName = inner.slice(0, lastAt);
            ver = inner.slice(lastAt + 1);
            aliasOf = name;
          }
        }
        const key = realName + "@" + ver;
        if (!map.has(key)) {
          map.set(key, { ecosystem: "npm", name: realName, aliasOf, version: ver, isRange: false, range: null, dev: Boolean(entry.dev) });
        }
        if (entry.dependencies) walk(entry.dependencies);
      }
    };
    walk(json.dependencies);
  }

  return {
    format: "package-lock.json (v" + (json.lockfileVersion || 1) + ")",
    ecosystem: "npm",
    hasRanges: false,
    items: Array.from(map.values()).sort((a, b) => a.name.localeCompare(b.name)),
    skipped,
  };
}

function parsePackageJson(json) {
  const map = new Map();
  const skipped = [];
  let hasRanges = false;

  const addGroup = (group, dev) => {
    if (!group || typeof group !== "object") return;
    for (const [name, rawSpec] of Object.entries(group)) {
      if (typeof rawSpec !== "string") continue;
      const spec = rawSpec.trim();
      if (/^(workspace:|file:|link:|git|github:|https?:)/i.test(spec)) {
        skipped.push({ name, reason: "Local/workspace/git dependency (" + spec.slice(0, 36) + ")" });
        continue;
      }
      let realName = name;
      let aliasOf = null;
      let verSpec = spec;
      if (spec.startsWith("npm:")) {
        const inner = spec.slice(4);
        const lastAt = inner.lastIndexOf("@");
        if (lastAt > 0) {
          realName = inner.slice(0, lastAt);
          verSpec = inner.slice(lastAt + 1);
          aliasOf = name;
        }
      }
      const isExact = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(verSpec);
      if (!isExact) hasRanges = true;
      // Never pretend a range is an installed version: check "latest" and mark isRange: true!
      const version = isExact ? verSpec : "latest";
      const key = realName + "@" + version + (isExact ? "" : ":" + verSpec);
      if (!map.has(key)) {
        map.set(key, {
          ecosystem: "npm",
          name: realName,
          aliasOf,
          version,
          isRange: !isExact,
          range: isExact ? null : verSpec,
          dev,
        });
      }
    }
  };

  addGroup(json.dependencies, false);
  addGroup(json.optionalDependencies, false);
  addGroup(json.devDependencies, true);

  return {
    format: "package.json (unpinned ranges checked against latest registry release)",
    ecosystem: "npm",
    hasRanges,
    items: Array.from(map.values()).sort((a, b) => a.name.localeCompare(b.name)),
    skipped,
  };
}

function parseRequirementsTxt(text) {
  const map = new Map();
  const skipped = [];
  let hasRanges = false;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    if (/^(git\+|https?:|file:|\.\/|\.\.\/)/i.test(line)) {
      skipped.push({ name: line.slice(0, 42), reason: "Direct URL/git/local requirement" });
      continue;
    }
    const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:(===?|>=|<=|~=|!=|>|<)\s*([^;\s,]+))?/.exec(line);
    if (!m) continue;
    const name = m[1];
    const op = m[2] || null;
    const val = m[3] ? m[3].trim() : null;
    const isExact = (op === "==" || op === "===") && Boolean(val);
    if (!isExact) hasRanges = true;
    const version = isExact ? val : "latest";
    const key = name.toLowerCase() + "@" + version;
    if (!map.has(key)) {
      map.set(key, {
        ecosystem: "pypi",
        name,
        aliasOf: null,
        version,
        isRange: !isExact,
        range: isExact ? null : (op && val ? op + val : "unpinned"),
        dev: false,
      });
    }
  }
  return {
    format: "requirements.txt",
    ecosystem: "pypi",
    hasRanges,
    items: Array.from(map.values()).sort((a, b) => a.name.localeCompare(b.name)),
    skipped,
  };
}
