import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  requireServerEnv,
  buildAuthoritativeCheckout,
  verifyStripeSignature,
  handleStripeWebhook,
  logEvent
} from "./security_hardened.mjs";

function signStripe(rawBody, secret, ts) {
  const sig = crypto.createHmac("sha256", secret).update(`${ts}.${rawBody}`, "utf8").digest("hex");
  return `t=${ts},v1=${sig}`;
}

test("rejects public VITE_/NEXT_PUBLIC_ prefixes for server secrets", () => {
  assert.throws(() => requireServerEnv("VITE_SUPABASE_SERVICE_ROLE_KEY", { VITE_SUPABASE_SERVICE_ROLE_KEY: "x" }));
  assert.throws(() => requireServerEnv("NEXT_PUBLIC_STRIPE_SECRET", { NEXT_PUBLIC_STRIPE_SECRET: "x" }));
  assert.equal(requireServerEnv("SUPABASE_SERVICE_ROLE_KEY", { SUPABASE_SERVICE_ROLE_KEY: "srv_ok" }), "srv_ok");
});

test("ignores client-tampered prices and resolves authoritative catalog total", () => {
  const quote = buildAuthoritativeCheckout({ userId: "usr_123", planId: "pro", amountCents: 1, isAdmin: true });
  assert.equal(quote.amountCents, 7900);
  assert.equal(quote.currency, "usd");
  assert.throws(() => buildAuthoritativeCheckout({ userId: "usr_123", planId: "free-admin-hack" }));
});

test("verifies Stripe HMAC signature and blocks replay outside 5-min window", () => {
  const secret = "whsec_test_demo_secret";
  const body = JSON.stringify({ id: "evt_1", type: "checkout.session.completed" });
  const now = 1767000000;
  const goodHdr = signStripe(body, secret, now - 60);
  const oldHdr = signStripe(body, secret, now - 600);
  assert.equal(verifyStripeSignature(body, goodHdr, secret, 300, now), true);
  assert.equal(verifyStripeSignature(body, oldHdr, secret, 300, now), false);
  assert.equal(verifyStripeSignature(body + " ", goodHdr, secret, 300, now), false);
});

test("processes valid webhook once and ignores duplicate retries", async () => {
  const secret = "whsec_test_demo_secret";
  const nowSec = Math.floor(Date.now() / 1000);
  const rawBody = JSON.stringify({
    id: "evt_idem_01",
    type: "checkout.session.completed",
    data: { object: { metadata: { workspace_id: "ws_42", plan_id: "pro" } } }
  });
  const hdr = signStripe(rawBody, secret, nowSec);
  const seen = new Set();
  const upgrades = [];

  const first = await handleStripeWebhook({
    rawBody, signatureHeader: hdr, webhookSecret: secret, seenEvents: seen,
    onUpgradePlan: async (u) => upgrades.push(u), log: () => {}
  });
  const second = await handleStripeWebhook({
    rawBody, signatureHeader: hdr, webhookSecret: secret, seenEvents: seen,
    onUpgradePlan: async (u) => upgrades.push(u), log: () => {}
  });

  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.equal(second.body.duplicate, true);
  assert.equal(upgrades.length, 1);
  assert.deepEqual(upgrades[0], { workspaceId: "ws_42", planId: "pro" });
});

test("structured logger redacts sensitive fields", () => {
  const lines = [];
  logEvent("error", "auth.fail", { userId: "u1", password: "secret", email: "test@example.com", service_role: "xyz" }, (s) => lines.push(s));
  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.userId, "u1");
  assert.equal(parsed.password, "[REDACTED]");
  assert.equal(parsed.email, "[REDACTED]");
  assert.equal(parsed.service_role, "[REDACTED]");
});
