// Polite HTTP helper with HTTP 429/503 Retry-After backoff and concurrency limiting.

export function parseRetryAfterMs(headerVal) {
  if (!headerVal) return null;
  const trimmed = String(headerVal).trim();
  if (/^\d+$/.test(trimmed)) return Math.min(Number(trimmed) * 1000, 15000);
  const dt = Date.parse(trimmed);
  if (Number.isFinite(dt)) {
    const diff = dt - Date.now();
    return diff > 0 ? Math.min(diff, 15000) : 0;
  }
  return null;
}

export function abortError() {
  const e = new Error("This check was cancelled.");
  e.name = "AbortError";
  return e;
}

export function fetchWithSignal(signal) {
  return async (url, options = {}) => {
    if (signal?.aborted) throw abortError();
    const res = await globalThis.fetch(url, signal ? { ...options, signal } : options);
    if (signal?.aborted) throw abortError();
    return res;
  };
}

export async function politeFetch(url, options = {}, { maxRetries = 3, baseDelayMs = 450, fetchImpl = globalThis.fetch, sleepImpl } = {}) {
  const sleep = sleepImpl || ((ms) => new Promise((r) => setTimeout(r, ms)));
  let attempt = 0;
  while (true) {
    if (options.signal?.aborted) throw abortError();
    const res = await fetchImpl(url, options);
    if (options.signal?.aborted) throw abortError();
    if ((res.status === 429 || res.status === 503) && attempt < maxRetries) {
      const retryAfter = parseRetryAfterMs(res.headers?.get?.("retry-after"));
      const delay = retryAfter != null ? retryAfter : Math.min(baseDelayMs * Math.pow(2, attempt), 8000);
      attempt++;
      await sleep(delay);
      continue;
    }
    return res;
  }
}

export function createRateLimiter(maxConcurrency = 3, minGapMs = 100, sleepImpl) {
  const sleep = sleepImpl || ((ms) => new Promise((r) => setTimeout(r, ms)));
  let active = 0;
  let lastStart = 0;
  const queue = [];

  const next = async () => {
    if (active >= maxConcurrency || queue.length === 0) return;
    const job = queue.shift();
    active++;
    const now = Date.now();
    const wait = Math.max(0, lastStart + minGapMs - now);
    lastStart = now + wait;
    if (wait > 0) await sleep(wait);
    try {
      const val = await job.fn();
      job.resolve(val);
    } catch (err) {
      job.reject(err);
    } finally {
      active--;
      next();
    }
  };

  return function schedule(fn) {
    return new Promise((resolve, reject) => {
      queue.push({ fn, resolve, reject });
      next();
    });
  };
}
