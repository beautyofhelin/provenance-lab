// Local browser-side parser for package-lock.json, package.json, and requirements.txt.
// Nothing is uploaded; everything stays in the user's browser.

export function parseDependencyFile(filename, text) {
  const lower = (filename || "").toLowerCase();
  const trimmed = text.trim();

  if (lower.endsWith(".txt") || (!trimmed.startsWith("{") && !trimmed.startsWith("["))) {
    return parseRequirementsTxt(text);
  }

  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    throw new Error("Could not parse JSON file: " + e.message);
  }

  // package-lock.json (v2/v3 uses "packages", v1 uses "dependencies")
  if (json.lockfileVersion || json.packages) {
    return parsePackageLock(json);
  }

  // package.json
  if (json.dependencies || json.devDependencies || json.peerDependencies || json.optionalDependencies) {
    return parsePackageJson(json);
  }

  throw new Error("Unrecognized file format. Drop a package-lock.json, package.json, or requirements.txt.");
}

function parsePackageLock(json) {
  const map = new Map();

  if (json.packages && typeof json.packages === "object") {
    for (const [pkgPath, entry] of Object.entries(json.packages)) {
      if (!pkgPath || pkgPath === "" || !entry?.version) continue;
      // Extract package name from last node_modules/ segment
      const idx = pkgPath.lastIndexOf("node_modules/");
      if (idx === -1) continue;
      const name = pkgPath.slice(idx + "node_modules/".length);
      if (!name || entry.link) continue;
      const key = name + "@" + entry.version;
      if (!map.has(key)) {
        map.set(key, {
          ecosystem: "npm",
          name,
          version: entry.version,
          dev: Boolean(entry.dev),
          integrity: entry.integrity || null,
        });
      }
    }
  } else if (json.dependencies && typeof json.dependencies === "object") {
    const walk = (deps) => {
      for (const [name, entry] of Object.entries(deps)) {
        if (!entry?.version) continue;
        const key = name + "@" + entry.version;
        if (!map.has(key)) {
          map.set(key, {
            ecosystem: "npm",
            name,
            version: entry.version,
            dev: Boolean(entry.dev),
            integrity: entry.integrity || null,
          });
        }
        if (entry.dependencies) walk(entry.dependencies);
      }
    };
    walk(json.dependencies);
  }

  return {
    format: "package-lock.json (v" + (json.lockfileVersion || 1) + ")",
    ecosystem: "npm",
    items: Array.from(map.values()).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

function parsePackageJson(json) {
  const map = new Map();
  const addGroup = (group, dev) => {
    if (!group || typeof group !== "object") return;
    for (const [name, range] of Object.entries(group)) {
      if (typeof range !== "string") continue;
      // Resolve exact version if pinned, otherwise use "latest"
      const clean = range.replace(/^[~^=v\s]+/, "").trim();
      const version = /^\d+\.\d+\.\d+/.test(clean) ? clean.split(/\s+/)[0] : "latest";
      const key = name + "@" + version;
      if (!map.has(key)) {
        map.set(key, { ecosystem: "npm", name, version, dev, range });
      }
    }
  };
  addGroup(json.dependencies, false);
  addGroup(json.optionalDependencies, false);
  addGroup(json.devDependencies, true);

  return {
    format: "package.json",
    ecosystem: "npm",
    items: Array.from(map.values()).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

function parseRequirementsTxt(text) {
  const map = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-") || line.startsWith("http")) continue;
    // Match pkg==1.2.3 or pkg>=1.2.3 or pkg
    const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:(===?)\s*([^;\s,]+))?/.exec(line);
    if (!m) continue;
    const name = m[1];
    const version = m[2] && m[3] ? m[3].trim() : "latest";
    const key = name.toLowerCase() + "@" + version;
    if (!map.has(key)) {
      map.set(key, { ecosystem: "pypi", name, version, dev: false });
    }
  }
  return {
    format: "requirements.txt",
    ecosystem: "pypi",
    items: Array.from(map.values()).sort((a, b) => a.name.localeCompare(b.name)),
  };
}
