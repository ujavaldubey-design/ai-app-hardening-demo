// HARDENED EXAMPLE (FastStack Digital AI-App Rescue Pattern)
// Zero external dependencies — standard Web/Node crypto.

import crypto from "node:crypto";

// 1. Authoritative server-side catalog (NEVER trust browser-supplied prices)
export const PLAN_CATALOG = Object.freeze({
  starter: { amountCents: 2900, currency: "usd", label: "Starter Monthly" },
  pro: { amountCents: 7900, currency: "usd", label: "Pro Monthly" }
});

// 2. Server-only secret loader (throws early if misconfigured; never falls back to hardcoded keys)
export function requireServerEnv(name, env = process.env) {
  if (/^(VITE_|NEXT_PUBLIC_|PUBLIC_)/i.test(name)) {
    throw new Error(`Security violation: refuse to load server secret from public prefix ${name}`);
  }
  const val = String(env[name] || "").trim();
  if (!val) throw new Error(`Missing required server env var: ${name}`);
  return val;
}

// 3. Structured JSON logger with automatic redaction
const REDACT_KEYS = /password|secret|token|authorization|service_role|stripe_key|email/i;
export function logEvent(level, event, meta = {}, sink = console.log) {
  const safeMeta = {};
  for (const [k, v] of Object.entries(meta)) {
    safeMeta[k] = REDACT_KEYS.test(k) ? "[REDACTED]" : v;
  }
  sink(JSON.stringify({ ts: new Date().toISOString(), level, event, ...safeMeta }));
}

// 4. Server-side checkout quote calculator (ignores client amount/isAdmin flags completely)
export function buildAuthoritativeCheckout({ userId, planId }) {
  if (!userId) throw new Error("Authentication required");
  const plan = PLAN_CATALOG[String(planId || "").toLowerCase()];
  if (!plan) throw new Error(`Unknown planId: ${planId}`);
  return { userId, planId, amountCents: plan.amountCents, currency: plan.currency };
}

// 5. Constant-time Stripe webhook signature verifier (HMAC-SHA256 + 5-min replay tolerance)
export function verifyStripeSignature(rawBody, signatureHeader, webhookSecret, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  if (!rawBody || !signatureHeader || !webhookSecret) return false;
  const parts = Object.fromEntries(
    String(signatureHeader)
      .split(",")
      .map((kv) => kv.trim().split("="))
      .filter((pair) => pair.length === 2)
  );
  const ts = Number(parts.t);
  const sig = parts.v1;
  if (!Number.isFinite(ts) || !sig) return false;
  if (Math.abs(nowSec - ts) > toleranceSec) return false;

  const expected = crypto
    .createHmac("sha256", webhookSecret)
    .update(`${ts}.${rawBody}`, "utf8")
    .digest("hex");

  const a = Buffer.from(sig, "hex");
  const b = Buffer.from(expected, "hex");
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

// 6. Idempotent webhook handler
export async function handleStripeWebhook({ rawBody, signatureHeader, webhookSecret, seenEvents, onUpgradePlan, log = logEvent }) {
  if (!verifyStripeSignature(rawBody, signatureHeader, webhookSecret)) {
    log("warn", "webhook.signature_invalid", { hasHeader: !!signatureHeader });
    return { status: 400, body: { ok: false, error: "Invalid signature" } };
  }
  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    log("error", "webhook.invalid_json", {});
    return { status: 400, body: { ok: false, error: "Invalid JSON" } };
  }
  if (!event || !event.id) return { status: 400, body: { ok: false, error: "Missing event id" } };
  if (seenEvents.has(event.id)) {
    log("info", "webhook.duplicate_ignored", { eventId: event.id });
    return { status: 200, body: { ok: true, duplicate: true } };
  }
  seenEvents.add(event.id);

  if (event.type === "checkout.session.completed") {
    const workspaceId = event.data?.object?.metadata?.workspace_id;
    const planId = event.data?.object?.metadata?.plan_id;
    if (!workspaceId || !PLAN_CATALOG[planId]) {
      log("warn", "webhook.missing_metadata", { eventId: event.id });
      return { status: 422, body: { ok: false, error: "Invalid checkout metadata" } };
    }
    await onUpgradePlan({ workspaceId, planId });
    log("info", "webhook.plan_upgraded", { eventId: event.id, workspaceId, planId });
  }
  return { status: 200, body: { ok: true } };
}
