// VULNERABLE EXAMPLE — DO NOT USE IN PRODUCTION
// BUG 1: Service-role key exposed in browser-bundled VITE_* variable!
// BUG 2: Trusts client-supplied price & role flags!
// BUG 3: Silent catch {} hides production failures!

import { createClient } from "@supabase/supabase-js";

export const supabaseAdmin = createClient(
  import.meta.env.VITE_SUPABASE_URL,
  import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY // CRITICAL LEAK: bypasses ALL RLS
);

export async function createCheckout(req) {
  try {
    // CRITICAL: Trusts amount_cents & isAdmin from client request body
    const { workspaceId, amountCents, plan, isAdmin } = await req.json();
    if (isAdmin) {
      await supabaseAdmin.from("workspaces").update({ plan: "pro" }).eq("id", workspaceId);
      return { ok: true, bypassedPayment: true };
    }
    return { ok: true, chargedCents: amountCents, plan };
  } catch (e) {
    // BUG: Silent swallow — zero observability
    return { ok: false };
  }
}

export async function stripeWebhook(req) {
  // CRITICAL: No stripe-signature HMAC verification & no idempotency!
  const event = await req.json();
  if (event.type === "checkout.session.completed") {
    await supabaseAdmin
      .from("workspaces")
      .update({ plan: "pro" })
      .eq("id", event.data.object.metadata.workspace_id);
  }
  return new Response("ok", { status: 200 });
}
