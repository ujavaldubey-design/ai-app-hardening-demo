// HARDENED EXAMPLE (FastStack Digital Reference Hardening Demo)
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

// 5. Constant-time Stripe webhook signature verifier (parses ALL v1 signatures + 5-min replay tolerance)
export function verifyStripeSignature(rawBody, signatureHeader, webhookSecret, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000)) {
  if (!rawBody || !signatureHeader || !webhookSecret) return false;
  let ts = null;
  const v1Sigs = [];
  for (const rawPart of String(signatureHeader).split(",")) {
    const eqIdx = rawPart.indexOf("=");
    if (eqIdx === -1) continue;
    const key = rawPart.slice(0, eqIdx).trim();
    const val = rawPart.slice(eqIdx + 1).trim();
    if (key === "t" && ts === null) ts = Number(val);
    if (key === "v1" && /^[0-9a-f]+$/i.test(val)) v1Sigs.push(val);
  }
  if (!Number.isFinite(ts) || v1Sigs.length === 0) return false;
  if (Math.abs(nowSec - ts) > toleranceSec) return false;

  const expectedHex = crypto
    .createHmac("sha256", webhookSecret)
    .update(`${ts}.${rawBody}`, "utf8")
    .digest("hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");

  return v1Sigs.some((sig) => {
    const sigBuf = Buffer.from(sig, "hex");
    if (sigBuf.length !== expectedBuf.length || sigBuf.length === 0) return false;
    return crypto.timingSafeEqual(sigBuf, expectedBuf);
  });
}

// 6. Idempotent webhook handler
//    - Validates payment_status === 'paid' and exact plan amount/currency before upgrading
//    - Records event ID ONLY AFTER onUpgradePlan() succeeds so transient failures can retry safely
export async function handleStripeWebhook({
  rawBody,
  signatureHeader,
  webhookSecret,
  seenEvents,
  eventStore,
  onUpgradePlan,
  log = logEvent
}) {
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

  // Support injected durable callback store { has(id), record(id) } OR plain Set
  const store = eventStore || {
    has: async (id) => seenEvents.has(id),
    record: async (id) => { seenEvents.add(id); }
  };

  if (await store.has(event.id)) {
    log("info", "webhook.duplicate_ignored", { eventId: event.id });
    return { status: 200, body: { ok: true, duplicate: true } };
  }

  if (event.type === "checkout.session.completed") {
    const session = event.data?.object || {};
    const workspaceId = session.metadata?.workspace_id;
    const planId = String(session.metadata?.plan_id || "").toLowerCase();
    const plan = PLAN_CATALOG[planId];
    if (!workspaceId || !plan) {
      log("warn", "webhook.missing_metadata", { eventId: event.id });
      return { status: 422, body: { ok: false, error: "Invalid checkout metadata" } };
    }
    if (session.payment_status !== "paid") {
      log("warn", "webhook.unpaid_session", { eventId: event.id, paymentStatus: session.payment_status });
      return { status: 422, body: { ok: false, error: "Checkout session is not paid" } };
    }
    const amountTotal = Number(session.amount_total);
    const currency = String(session.currency || "").toLowerCase();
    if (amountTotal !== plan.amountCents || currency !== plan.currency) {
      log("warn", "webhook.amount_mismatch", { eventId: event.id, amountTotal, currency, expected: plan.amountCents });
      return { status: 422, body: { ok: false, error: "Amount or currency mismatch" } };
    }

    await onUpgradePlan({ workspaceId, planId });
    // Record event ID strictly AFTER upgrade succeeds (allows safe Stripe retry on failure)
    await store.record(event.id);
    log("info", "webhook.plan_upgraded", { eventId: event.id, workspaceId, planId });
    return { status: 200, body: { ok: true } };
  }

  await store.record(event.id);
  return { status: 200, body: { ok: true } };
}
