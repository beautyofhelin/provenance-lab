// Extracts declared repository metadata from npm or PyPI registry JSON
// and compares it neutrally against the verified Fulcio certificate repository.

export function normalizeRepoSlug(raw) {
  if (!raw || typeof raw !== "string") return null;
  let s = raw.trim();
  if (!s) return null;
  // Shorthand like "github:owner/repo" or "gitlab:owner/repo"
  const shortMatch = s.match(/^(github|gitlab):([\w.-]+\/[\w.-]+)/i);
  if (shortMatch) {
    const host = shortMatch[1].toLowerCase() === "gitlab" ? "gitlab.com" : "github.com";
    return host + "/" + shortMatch[2].replace(/\.git$/i, "").toLowerCase();
  }
  // Bare "owner/repo"
  if (/^[\w.-]+\/[\w.-]+$/.test(s)) {
    return "github.com/" + s.replace(/\.git$/i, "").toLowerCase();
  }
  // Strip git+ prefix or ssh git@host:owner/repo
  s = s.replace(/^git\+/i, "");
  const sshMatch = s.match(/^git@(github\.com|gitlab\.com):([\w.-]+\/[\w.-]+?)(?:\.git)?(?:\/.*)?$/i);
  if (sshMatch) {
    return sshMatch[1].toLowerCase() + "/" + sshMatch[2].toLowerCase();
  }
  try {
    const u = new URL(s.startsWith("http") || s.startsWith("git://") ? s.replace(/^git:\/\//i, "https://") : "https://" + s);
    const host = u.hostname.replace(/^www\./i, "").toLowerCase();
    if (host !== "github.com" && host !== "gitlab.com") return null;
    const parts = u.pathname.replace(/^\/+|\/+$/g, "").split("/");
    if (parts.length < 2) return null;
    const repo = parts[1].replace(/\.git$/i, "");
    return host + "/" + parts[0].toLowerCase() + "/" + repo.toLowerCase();
  } catch {
    return null;
  }
}

export function extractDeclaredRepo(ecosystem, meta) {
  if (!meta) return { url: null, slug: null };
  if (ecosystem === "npm") {
    const r = meta.repository;
    const url = typeof r === "string" ? r : (r && typeof r.url === "string" ? r.url : null);
    return { url, slug: normalizeRepoSlug(url) };
  }
  if (ecosystem === "pypi") {
    const urls = meta.project_urls || {};
    const priorityKeys = ["Source", "Source Code", "Repository", "Code", "GitHub", "GitLab", "Homepage", "Home"];
    for (const k of priorityKeys) {
      for (const [uk, uv] of Object.entries(urls)) {
        if (uk.toLowerCase() === k.toLowerCase() && typeof uv === "string") {
          const slug = normalizeRepoSlug(uv);
          if (slug) return { url: uv, slug };
        }
      }
    }
    for (const uv of Object.values(urls)) {
      if (typeof uv === "string") {
        const slug = normalizeRepoSlug(uv);
        if (slug) return { url: uv, slug };
      }
    }
    if (typeof meta.home_page === "string") {
      const slug = normalizeRepoSlug(meta.home_page);
      if (slug) return { url: meta.home_page, slug };
    }
  }
  return { url: null, slug: null };
}

export function compareDeclaredAndVerifiedRepo(declared, verifiedRepoName, issuer = "") {
  const host = String(issuer || "").includes("gitlab") ? "gitlab.com" : "github.com";
  const verifiedSlug = verifiedRepoName ? normalizeRepoSlug(host + "/" + verifiedRepoName) : null;
  if (!verifiedSlug) {
    return { status: "none", declaredSlug: declared?.slug || null, verifiedSlug: null, note: null };
  }
  if (!declared?.slug) {
    return {
      status: "undeclared",
      declaredSlug: null,
      declaredUrl: declared?.url || null,
      verifiedSlug,
      note: "Package metadata does not declare a GitHub/GitLab repository URL; verified certificate names " + verifiedRepoName + ".",
    };
  }
  if (declared.slug === verifiedSlug) {
    return {
      status: "match",
      declaredSlug: declared.slug,
      declaredUrl: declared.url,
      verifiedSlug,
      note: "Matches the repository declared in package metadata (" + declared.slug.replace(/^github\.com\//, "") + ").",
    };
  }
  return {
    status: "different",
    declaredSlug: declared.slug,
    declaredUrl: declared.url,
    verifiedSlug,
    note:
      "Metadata declares " + declared.slug.replace(/^github\.com\//, "") +
      ", while the verified build certificate names " + verifiedSlug.replace(/^github\.com\//, "") +
      ". Differences are often normal (org renames, monorepos, redirects, or separate release repos such as numpy/numpy-release).",
  };
}
