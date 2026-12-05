// Read-only probe proxy for the Risk Labs Proposer API.
// Allows GET and POST to api.risklabs.co only, under /v1/ or /propose/ paths.
// It never signs anything and never touches funds.

const ALLOWED_HOST = "api.risklabs.co";
const ALLOWED_PREFIXES = ["/v1/", "/propose/"];

function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return true; // same-origin GET requests may send no Origin
  try {
    const o = new URL(origin);
    if (o.host === req.headers.host) return true;
  } catch (e) {
    return false;
  }
  const extra = (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return extra.includes(origin);
}

module.exports = async function handler(req, res) {
  if (!originAllowed(req)) {
    res.status(403).json({ error: "origin not allowed" });
    return;
  }
  if (req.method !== "GET" && req.method !== "POST") {
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  let target;
  try {
    target = new URL(String(req.query.url || ""));
  } catch (e) {
    res.status(400).json({ error: "bad url" });
    return;
  }
  if (target.protocol !== "https:" || target.host !== ALLOWED_HOST) {
    res.status(403).json({ error: "host not allowed" });
    return;
  }
  if (!ALLOWED_PREFIXES.some((p) => target.pathname.startsWith(p))) {
    res.status(403).json({ error: "path not allowed" });
    return;
  }

  const init = { method: req.method, headers: { accept: "application/json" } };
  if (req.method === "POST") {
    init.headers["content-type"] = "application/json";
    init.body = typeof req.body === "string" ? req.body : JSON.stringify(req.body || {});
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 20000);
  init.signal = ctrl.signal;

  try {
    const upstream = await fetch(target.toString(), init);
    const text = await upstream.text();
    const retryAfter = upstream.headers.get("retry-after");
    const remaining = upstream.headers.get("x-ratelimit-remaining");
    if (retryAfter) res.setHeader("Retry-After", retryAfter);
    if (remaining) res.setHeader("X-RateLimit-Remaining", remaining);
    res.setHeader("Content-Type", upstream.headers.get("content-type") || "application/json");
    res.status(upstream.status).send(text);
  } catch (e) {
    res.status(502).json({ error: "upstream failed", detail: String(e && e.message ? e.message : e) });
  } finally {
    clearTimeout(timer);
  }
};
