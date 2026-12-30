// Small in-memory DOM used to run the real web app offline in Node, without browser dependencies.
const VOID = new Set(["area","base","br","col","embed","hr","img","input","link","meta","param","source","track","wbr"]);
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0" };
function decode(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === "#") return String.fromCodePoint(e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
    return ENT[e] ?? m;
  });
}
function escapeText(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

class TextNode {
  constructor(text) { this.text = text; this.parent = null; }
  get textContent() { return this.text; }
  serialize() { return escapeText(this.text); }
}

export class Element {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.attrs = new Map();
    this.childNodes = [];
    this.parent = null;
    this.listeners = new Map();
    this.style = {};
    this.disabled = false;
    this._value = undefined;
    const el = this;
    this.dataset = new Proxy({}, {
      get(_, k) { return el.attrs.get("data-" + String(k).replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())); },
      set(_, k, v) { el.attrs.set("data-" + String(k).replace(/[A-Z]/g, (c) => "-" + c.toLowerCase()), String(v)); return true; },
    });
    this.classList = {
      contains: (c) => el.classes().includes(c),
      add: (...cs) => { const a = new Set(el.classes()); cs.forEach((c) => a.add(c)); el.className = [...a].join(" "); },
      remove: (...cs) => { el.className = el.classes().filter((c) => !cs.includes(c)).join(" "); },
      toggle: (c, force) => {
        const on = force === undefined ? !el.classes().includes(c) : Boolean(force);
        if (on) el.classList.add(c); else el.classList.remove(c);
        return on;
      },
    };
  }
  classes() { return (this.attrs.get("class") || "").split(/\s+/).filter(Boolean); }
  get className() { return this.attrs.get("class") || ""; }
  set className(v) { this.attrs.set("class", String(v)); }
  get children() { return this.childNodes.filter((n) => n instanceof Element); }
  get value() {
    if (this._value !== undefined) return this._value;
    if (this.tagName === "SELECT") {
      const opts = this.querySelectorAll("option");
      const opt = opts.find((o) => o.attrs.has("selected")) || opts[0];
      return opt ? opt.value : "";
    }
    if (this.tagName === "OPTION") return this.attrs.get("value") ?? this.textContent;
    return this.attrs.get("value") ?? "";
  }
  set value(v) { this._value = String(v); }
  get href() { return this.attrs.get("href") || ""; }
  set href(v) { this.attrs.set("href", String(v)); }
  set title(v) { this.attrs.set("title", String(v)); }
  get title() { return this.attrs.get("title") || ""; }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  removeAttribute(k) { this.attrs.delete(k); }
  append(n) { n.parent = this; this.childNodes.push(n); }
  get textContent() { return this.childNodes.map((n) => n.textContent).join(""); }
  set textContent(v) { this.childNodes = []; this.append(new TextNode(String(v ?? ""))); }
  get innerHTML() { return this.childNodes.map((n) => n.serialize()).join(""); }
  set innerHTML(v) {
    this.childNodes = [];
    if (this.tagName === "SELECT") this._value = undefined;
    parseInto(this, String(v ?? ""));
  }
  serialize() {
    const tag = this.tagName.toLowerCase();
    const attrs = [...this.attrs].map(([k, v]) => " " + k + '="' + escapeText(v) + '"').join("");
    return "<" + tag + attrs + ">" + this.innerHTML + (VOID.has(tag) ? "" : "</" + tag + ">");
  }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  dispatch(type, extra = {}) {
    const event = { type, target: this, preventDefault() {}, ...extra };
    return (this.listeners.get(type) || []).map((fn) => fn(event));
  }
  descendants(out = []) {
    for (const c of this.children) { out.push(c); c.descendants(out); }
    return out;
  }
  matches(selector) {
    const m = selector.match(/^([a-zA-Z][\w-]*)?((?:[.#][\w-]+)*)$/);
    if (!m) throw new Error("Unsupported test selector: " + selector);
    if (m[1] && this.tagName.toLowerCase() !== m[1].toLowerCase()) return false;
    for (const part of m[2].match(/[.#][\w-]+/g) || []) {
      if (part[0] === "." && !this.classList.contains(part.slice(1))) return false;
      if (part[0] === "#" && this.attrs.get("id") !== part.slice(1)) return false;
    }
    return true;
  }
  querySelectorAll(selector) {
    const out = [];
    for (const el of this.descendants()) {
      const hit = selector.split(",").some((sel) => {
        const parts = sel.trim().split(/\s+/);
        if (!el.matches(parts[parts.length - 1])) return false;
        let p = el.parent;
        for (let i = parts.length - 2; i >= 0; i--) {
          while (p && !p.matches(parts[i])) p = p.parent;
          if (!p) return false;
          p = p.parent;
        }
        return true;
      });
      if (hit) out.push(el);
    }
    return out;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  getElementById(id) { return this.descendants().find((e) => e.attrs.get("id") === id) || null; }
}

function parseInto(root, html) {
  const re = /<!--[\s\S]*?-->|<!DOCTYPE[^>]*>|<\/([a-zA-Z][\w:-]*)\s*>|<([a-zA-Z][\w:-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>|[^<]+|</gi;
  let cur = root;
  let m;
  while ((m = re.exec(html))) {
    const tok = m[0];
    if (tok.startsWith("<!--") || /^<!DOCTYPE/i.test(tok)) continue;
    if (m[1]) {
      const tag = m[1].toUpperCase();
      let p = cur;
      while (p && p !== root && p.tagName !== tag) p = p.parent;
      if (p && p !== root) cur = p.parent;
    } else if (m[2]) {
      const el = new Element(m[2]);
      const attrs = m[3] || "";
      const ar = /([^\s=\/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
      let a;
      while ((a = ar.exec(attrs))) {
        el.attrs.set(a[1], decode(a[2] ?? a[3] ?? a[4] ?? ""));
        if (a[1] === "disabled") el.disabled = true;
      }
      cur.append(el);
      if (!VOID.has(m[2].toLowerCase()) && !attrs.trim().endsWith("/")) cur = el;
    } else {
      cur.append(new TextNode(decode(tok)));
    }
  }
}

export function createDocument(html) {
  const doc = new Element("document");
  doc.innerHTML = html;
  doc.createElement = (tag) => new Element(tag);
  return doc;
}
