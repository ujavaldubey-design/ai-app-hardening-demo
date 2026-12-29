# 3-Minute Loom / YouTube Walkthrough Script — AI-App Hardening Demo

Target duration: **2:50 – 3:05** (one clean screen-record take, VS Code / terminal zoomed to `140%`).

---

## 0:00 – 0:25 | Hook (Show `before-vulnerable/api_handlers.js`)
> "If you built your SaaS prototype with Lovable, Bolt, v0, or Replit, it probably looks great — until you try to take real money. Here are the 4 exact production bugs I find in almost every AI-generated repo before launch."

- Highlight `VITE_SUPABASE_SERVICE_ROLE_KEY`, `if (isAdmin)`, unsigned `stripeWebhook`, and empty `catch (e)`.

## 0:25 – 0:55 | Bug #1: Database RLS (`before-vulnerable/supabase_schema.sql` → `after-hardened/supabase_rls_hardened.sql`)
> "First, Row-Level Security. Without RLS, anyone with your public anon key can read every customer's invoices. In the hardened schema, RLS is enabled on every table, policies lock reads to `auth.uid()`, and we revoke column-level update access on `plan` and `stripe_customer_id` so no user can upgrade themselves for free."

## 0:55 – 1:35 | Bug #2 & #3: Secrets + Authoritative Pricing (`after-hardened/security_hardened.mjs`)
> "Second, never put server secrets behind `VITE_` or `NEXT_PUBLIC_` — Vite compiles those straight into browser DevTools. Our `requireServerEnv()` guard throws immediately if someone tries. Third, checkout totals always come from the server-side `PLAN_CATALOG` — client-sent `amountCents` or `isAdmin` flags are ignored completely."

## 1:35 – 2:15 | Bug #4: Signed, Idempotent Stripe Webhooks
> "Fourth, Stripe webhooks. Every incoming event verifies the raw-body HMAC-SHA256 signature using constant-time comparison, rejects timestamps older than 5 minutes to block replays, and deduplicates `event.id` so retries never double-credit a customer."

## 2:15 – 2:45 | Live Smoke Test Execution (Terminal)
Run:
```powershell
node --test after-hardened/smoke.test.mjs
```
> "All 5 smoke tests pass in milliseconds — covering secret-prefix blocking, tampered pricing, HMAC replay protection, duplicate webhook idempotency, and redacted JSON error logging."

## 2:45 – 3:00 | CTA
> "Before turning on paid traffic, run the free 8-point Pre-Flight Checker at **faststack-digital.pages.dev/rescue** — zero code uploaded. And if you want an independent 48-hour diagnostic audit of your own repo, that starts at **$299**, 100% credited toward any hardening sprint booked within 14 days."
