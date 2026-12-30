# FastStack Digital — Reference Hardening Implementation & Security Demo

A concise, zero-dependency **Reference Hardening Implementation & Security Demo** illustrating common before/after security and reliability patterns for **Lovable, Bolt, v0, and Replit** prototypes moving toward production.

> **Note:** This repository is a standalone reference demo using synthetic data and mocked callbacks — not a live customer codebase.

## Directory Structure

```text
ai-app-hardening-demo/
├── before-vulnerable/
│   ├── supabase_schema.sql      # Illustrative insecure schema (RLS disabled)
│   └── api_handlers.js          # Illustrative insecure handler patterns
├── after-hardened/
│   ├── supabase_rls_hardened.sql # Strict RLS + owner policies + column-level UPDATE grant (name only)
│   ├── security_hardened.mjs     # Server-only secrets, authoritative pricing, multi-v1 Stripe HMAC, post-success idempotency, redacted logger
│   └── smoke.test.mjs            # 8 automated Node smoke tests
├── README.md
└── 3MIN_WALKTHROUGH_SCRIPT.md
```

## Key Before → After Reference Fixes

| Vulnerability | Before (Vulnerable Prototype) | After (Reference Hardened Pattern) |
| --- | --- | --- |
| **Database Isolation** | RLS disabled on `workspaces` and `invoices` | RLS enabled with `auth.uid()` owner policies; `REVOKE UPDATE ON public.workspaces FROM anon, authenticated;` + `GRANT UPDATE (name)` only |
| **Secret Hygiene** | `VITE_SUPABASE_SERVICE_ROLE_KEY` bundled in browser | `requireServerEnv()` blocks `VITE_`/`NEXT_PUBLIC_`/`PUBLIC_` prefixes and fails closed |
| **Payment Verification** | Trusts raw JSON event without signature check | Constant-time `verifyStripeSignature()` parses all `v1` signatures (safe key rotation) + 5-min replay tolerance |
| **Checkout Integrity** | Trusts client `amountCents`, `isAdmin`, or unpaid events | `buildAuthoritativeCheckout()` resolves catalog prices; webhook validates `payment_status === 'paid'`, amount, and currency |
| **Retry-Safe Idempotency** | Marks event processed before write completes | Records event ID strictly **after** `onUpgradePlan()` succeeds via injected durable store callbacks |
| **Observability** | Silent `catch (e) { return { ok: false }; }` | Structured JSON logger (`logEvent`) redacting `password`, `secret`, `token`, `email`, and `service_role` |
| **Testing** | Zero tests | 8 passing `node:test` smoke tests |

## Run Smoke Tests Locally

```powershell
node --test after-hardened/smoke.test.mjs
```

---

Built by **Pratyush Dubey** — Founder & Lead Systems Architect, **FastStack Digital** (Surat, India).
- Global Track & AI-App Rescue: https://faststackdigital.com/rescue
- Pillar Guide: https://faststackdigital.com/guides/vibe-coding-cleanup-checklist.html
