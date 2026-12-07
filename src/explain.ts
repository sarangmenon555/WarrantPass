import type { MandateClaims } from "./types";

const TEXT: Record<string, { message: string; next_step: string; retryable?: boolean }> = {
  invalid_token: { message: "The pass token is missing, damaged or forged.", next_step: "Stop. Ask the owner for a valid pass token." },
  unknown_mandate: { message: "This pass is not recognised by the gate.", next_step: "Stop. Ask the owner for a new pass." },
  mandate_revoked: { message: "The owner revoked this pass.", next_step: "Stop all work and tell the owner you can no longer act." },
  mandate_expired: { message: "This pass has expired.", next_step: "Stop and ask the owner for a new pass." },
  parent_revoked: { message: "The pass this helper pass came from was revoked.", next_step: "Stop and tell the agent that gave you this pass." },
  parent_expired: { message: "The pass this helper pass came from has expired.", next_step: "Stop and tell the agent that gave you this pass." },
  parent_budget_exceeded: { message: "The parent pass does not have enough budget left for this payment.", next_step: "Do not retry. Tell the agent that gave you this pass." },
  mandate_paused: { message: "The owner has paused this pass.", next_step: "Stop for now and tell the owner you are waiting. Try again later; the owner can resume the pass.", retryable: true },
  parent_paused: { message: "The pass this helper pass came from is paused.", next_step: "Wait and tell the agent that gave you this pass.", retryable: true },
  merchant_not_allowed: { message: "That merchant is not on this pass's allowed list.", next_step: "Do not retry or look for a workaround. Tell the owner which merchant you tried to pay and why." },
  per_tx_limit_exceeded: { message: "That payment is above the per-payment limit.", next_step: "Pay a smaller amount, or ask the owner for a pass with a higher limit." },
  budget_exceeded: { message: "That payment would take you over the total budget.", next_step: "Check your remaining budget with GET /gateway/mandate, then pay less or ask the owner for more budget." },
  rate_limit_exceeded: { message: "You have made too many payments in the last hour.", next_step: "Wait before paying again, or ask the owner to raise the hourly limit.", retryable: true },
  recipient_not_allowed: { message: "That email domain is not on this pass's allowed list.", next_step: "Do not retry. Tell the owner who you tried to email and why." },
  invalid_request: { message: "The request was malformed. Amounts must be positive whole rupees and every required field must be present.", next_step: "Fix the request and try again.", retryable: true },
  delegation_exceeds_parent: { message: "A helper pass cannot be bigger than the pass it comes from.", next_step: "Ask for less budget, fewer merchants, fewer permissions or a shorter time." },
  delegation_not_allowed: { message: "This pass is not allowed to hand out helper passes.", next_step: "Do not retry. Do the work yourself or ask the owner." }
};

export function explain(reason: string) {
  const hit =
    TEXT[reason] ??
    (reason.startsWith("scope_missing:")
      ? { message: `This pass does not allow ${reason.split(":").slice(1).join(":")}.`, next_step: "Do not retry. Tell the owner you need that permission.", retryable: false }
      : { message: "The gate refused this request.", next_step: "Do not retry. Tell the owner what you were trying to do.", retryable: false });
  return { message: hit.message, next_step: hit.next_step, retryable: !!hit.retryable };
}

const rupees = (n: number) => `₹${n.toLocaleString("en-IN")}`;
const list = (a: string[]) => (a.length < 2 ? a.join("") : a.slice(0, -1).join(", ") + " and " + a[a.length - 1]);

export function summarize(c: MandateClaims, spent: number): string {
  const names: Record<string, string> = { "inbox:read": "read the inbox", pay: "make payments", "email:send": "send email" };
  const out = [c.scopes.length ? `You can ${list(c.scopes.map((s) => names[s] ?? s))}.` : "You cannot do anything with this pass."];
  if (c.scopes.includes("pay")) {
    out.push(
      c.merchants.length
        ? `You may pay ${list(c.merchants)}, up to ${rupees(Math.max(0, c.max - spent))} more in total and ${rupees(c.per_tx)} per payment.`
        : "You have nobody to pay, so every payment will be refused."
    );
    if (c.approve_over && c.approve_over < c.per_tx) out.push(`Payments above ${rupees(c.approve_over)} need the owner's approval first.`);
    if (c.max_per_hour) out.push(`You may make at most ${c.max_per_hour} payment${c.max_per_hour === 1 ? "" : "s"} an hour.`);
  }
  if (c.scopes.includes("email:send")) out.push(c.recipients.length ? `You may email people at ${list(c.recipients)} only.` : "You have no approved email domains, so every email will be refused.");
  if (c.strip_injections) out.push("Hidden instructions in emails are removed before you see them.");
  if (c.delegate && !c.parent) out.push("You may hand out smaller helper passes, never bigger ones.");
  return out.join(" ");
}
