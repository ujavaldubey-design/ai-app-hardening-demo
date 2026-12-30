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

test("accepts valid signature when multiple v1 signatures are present (secret rotation)", () => {
  const secret = "whsec_current_secret";
  const body = JSON.stringify({ id: "evt_rot", type: "checkout.session.completed" });
  const now = 1767000000;
  const staleSig = crypto.createHmac("sha256", "whsec_old_rotated").update(`${now}.${body}`, "utf8").digest("hex");
  const validSig = crypto.createHmac("sha256", secret).update(`${now}.${body}`, "utf8").digest("hex");
  const multiHdr = `t=${now},v1=${staleSig},v1=${validSig}`;
  const badMultiHdr = `t=${now},v1=${staleSig},v1=${"0".repeat(64)}`;
  assert.equal(verifyStripeSignature(body, multiHdr, secret, 300, now), true);
  assert.equal(verifyStripeSignature(body, badMultiHdr, secret, 300, now), false);
});

test("processes valid paid webhook once and ignores duplicate retries", async () => {
  const secret = "whsec_test_demo_secret";
  const nowSec = Math.floor(Date.now() / 1000);
  const rawBody = JSON.stringify({
    id: "evt_idem_01",
    type: "checkout.session.completed",
    data: {
      object: {
        payment_status: "paid",
        amount_total: 7900,
        currency: "usd",
        metadata: { workspace_id: "ws_42", plan_id: "pro" }
      }
    }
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

test("rejects unpaid checkout session and amount/currency mismatches", async () => {
  const secret = "whsec_test_demo_secret";
  const nowSec = Math.floor(Date.now() / 1000);
  const upgrades = [];
  const seen = new Set();

  const unpaidBody = JSON.stringify({
    id: "evt_unpaid_01",
    type: "checkout.session.completed",
    data: {
      object: {
        payment_status: "unpaid",
        amount_total: 7900,
        currency: "usd",
        metadata: { workspace_id: "ws_42", plan_id: "pro" }
      }
    }
  });
  const unpaidRes = await handleStripeWebhook({
    rawBody: unpaidBody,
    signatureHeader: signStripe(unpaidBody, secret, nowSec),
    webhookSecret: secret,
    seenEvents: seen,
    onUpgradePlan: async (u) => upgrades.push(u),
    log: () => {}
  });
  assert.equal(unpaidRes.status, 422);
  assert.equal(upgrades.length, 0);
  assert.equal(seen.has("evt_unpaid_01"), false);

  const tamperedBody = JSON.stringify({
    id: "evt_amt_01",
    type: "checkout.session.completed",
    data: {
      object: {
        payment_status: "paid",
        amount_total: 100,
        currency: "usd",
        metadata: { workspace_id: "ws_42", plan_id: "pro" }
      }
    }
  });
  const tamperedRes = await handleStripeWebhook({
    rawBody: tamperedBody,
    signatureHeader: signStripe(tamperedBody, secret, nowSec),
    webhookSecret: secret,
    seenEvents: seen,
    onUpgradePlan: async (u) => upgrades.push(u),
    log: () => {}
  });
  assert.equal(tamperedRes.status, 422);
  assert.equal(upgrades.length, 0);
  assert.equal(seen.has("evt_amt_01"), false);
});

test("does not record event ID if onUpgradePlan fails, allowing safe Stripe retry", async () => {
  const secret = "whsec_test_demo_secret";
  const nowSec = Math.floor(Date.now() / 1000);
  const rawBody = JSON.stringify({
    id: "evt_retry_01",
    type: "checkout.session.completed",
    data: {
      object: {
        payment_status: "paid",
        amount_total: 2900,
        currency: "usd",
        metadata: { workspace_id: "ws_99", plan_id: "starter" }
      }
    }
  });
  const hdr = signStripe(rawBody, secret, nowSec);
  const persisted = new Set();
  const eventStore = {
    has: async (id) => persisted.has(id),
    record: async (id) => { persisted.add(id); }
  };
  let attempts = 0;

  await assert.rejects(() => handleStripeWebhook({
    rawBody,
    signatureHeader: hdr,
    webhookSecret: secret,
    eventStore,
    onUpgradePlan: async () => { attempts++; throw new Error("Transient DB timeout"); },
    log: () => {}
  }), /Transient DB timeout/);
  assert.equal(persisted.has("evt_retry_01"), false);

  const retryRes = await handleStripeWebhook({
    rawBody,
    signatureHeader: hdr,
    webhookSecret: secret,
    eventStore,
    onUpgradePlan: async () => { attempts++; },
    log: () => {}
  });
  assert.equal(retryRes.status, 200);
  assert.equal(attempts, 2);
  assert.equal(persisted.has("evt_retry_01"), true);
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
