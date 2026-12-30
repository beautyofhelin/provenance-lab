// Validation for package names and versions, run before any registry request.

export class LookupError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "LookupError";
    this.code = code;
  }
}

// Uppercase letters remain readable because a few legacy npm packages used them.
const NPM_PART = "[A-Za-z0-9][A-Za-z0-9._~-]*";
const NPM_NAME = new RegExp("^(?:" + NPM_PART + "|@" + NPM_PART + "/" + NPM_PART + ")$");
const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/;

const NPM_EXACT = /^v?\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const NPM_TAG = /^[A-Za-z][A-Za-z0-9._-]*$/;
const PYPI_VERSION = /^v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:a|alpha|b|beta|c|rc|pre|preview)[-_.]?\d*)?(?:[-_.]?(?:post|rev|r)[-_.]?\d*|[-]\d+)?(?:[-_.]?dev[-_.]?\d*)?(?:\+[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)*)?$/i;

export function validatePackage(ecosystem, name, version = "latest") {
  const validName = typeof name === "string" && (
    ecosystem === "npm" ? name.length <= 214 && NPM_NAME.test(name) :
    ecosystem === "pypi" ? PYPI_NAME.test(name) : false
  );
  if (!validName) {
    throw new LookupError("invalid_name", "That is not a valid package name. " + (
      ecosystem === "pypi"
        ? "Use the form package-name or package-name@1.2.3."
        : "Use the form package-name, package-name@1.2.3 or @scope/package-name."
    ));
  }
  const validVersion = typeof version === "string" && version.length > 0 && version.length <= 128 && (
    ecosystem === "npm"
      ? NPM_EXACT.test(version) || NPM_TAG.test(version)
      : version === "latest" || PYPI_VERSION.test(version)
  );
  if (!validVersion) {
    throw new LookupError("invalid_version", "That is not a valid package version. Enter an exact version, or leave the version off to check the latest release.");
  }
  return { name, version };
}

export function parsePackageSpec(ecosystem, input) {
  if (typeof input !== "string") return validatePackage(ecosystem, "", "latest");
  // Surrounding spaces from pasting are harmless; spaces inside the name are not.
  const raw = input.trim();
  if (!raw || /[\s<>"'\\\u0000-\u001f\u007f]/.test(raw)) {
    return validatePackage(ecosystem, "", "latest");
  }

  let name = raw;
  let version = "latest";
  if (ecosystem === "pypi" && raw.includes("==")) {
    const i = raw.indexOf("==");
    name = raw.slice(0, i);
    version = raw.slice(i + 2);
  } else if (ecosystem === "npm" && raw.startsWith("@")) {
    const slash = raw.indexOf("/");
    if (slash === -1) return validatePackage(ecosystem, "", "latest");
    const at = raw.indexOf("@", slash + 1);
    if (at !== -1) {
      name = raw.slice(0, at);
      version = raw.slice(at + 1);
    }
  } else {
    const at = raw.indexOf("@");
    if (at !== -1) {
      name = raw.slice(0, at);
      version = raw.slice(at + 1);
    }
  }
  return validatePackage(ecosystem, name, version);
}
