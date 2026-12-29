# FastStack Digital — AI-App Hardening Proof Demo (Before vs. After)

A realistic, zero-dependency reference repository showing the exact security and reliability fixes FastStack Digital applies when hardening production-blocked **Lovable, Bolt, v0, and Replit** applications.

## Directory Structure

```text
FastStack_Proof_Demo/
├── before-vulnerable/
│   ├── supabase_schema.sql      # RLS disabled, users can escalate plan
│   └── api_handlers.js          # Exposed VITE_ service_role key, unsigned webhook, client pricing
├── after-hardened/
│   ├── supabase_rls_hardened.sql # Strict RLS + owner policies + column-level revoke
│   ├── security_hardened.mjs     # Server-only secrets, authoritative pricing, Stripe HMAC + idempotency, redacted logger
│   └── smoke.test.mjs            # 5 automated Node smoke tests
├── README.md
└── 3MIN_WALKTHROUGH_SCRIPT.md
```

## Key Before → After Fixes

| Vulnerability | Before (Vulnerable Prototype) | After (Hardened Production Pattern) |
| --- | --- | --- |
| **Database Isolation** | RLS disabled on `workspaces` and `invoices` | RLS enabled on every table with `auth.uid()` owner policies and `revoke update (plan, stripe_customer_id)` |
| **Secret Hygiene** | `VITE_SUPABASE_SERVICE_ROLE_KEY` bundled in browser | `requireServerEnv()` blocks `VITE_`/`NEXT_PUBLIC_`/`PUBLIC_` prefixes and fails closed |
| **Payment Verification** | Trusts raw JSON event without signature check | Constant-time `verifyStripeSignature()` (HMAC-SHA256 + 5-min replay tolerance + `seenEvents` idempotency) |
| **Pricing & Admin Trust** | Trusts `amountCents` and `isAdmin` from request body | `buildAuthoritativeCheckout()` ignores client totals and computes price strictly from `PLAN_CATALOG` |
| **Observability** | Silent `catch (e) { return { ok: false }; }` | Structured JSON logger (`logEvent`) redacting `password`, `secret`, `token`, `email`, and `service_role` |
| **Testing** | Zero tests | 5 passing `node:test` smoke tests |

## Run Smoke Tests Locally

```powershell
node --test after-hardened/smoke.test.mjs
```

---

Built by **Pratyush Dubey** — Founder & Lead Systems Architect, **FastStack Digital** (Surat, India).
- Global Track & AI-App Rescue: https://faststack-digital.pages.dev/rescue
- Pillar Guide: https://faststack-digital.pages.dev/guides/vibe-coding-cleanup-checklist.html
