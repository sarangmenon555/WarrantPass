# WarrantPass

A spending and permissions layer for AI agents, running entirely on Cloudflare Workers and D1.

WarrantPass lets a person give an AI agent a signed pass (called a mandate in the code and API) instead of a password: a budget, a per-payment cap, allowed merchants, allowed email domains, permissions and an expiry. Every agent action goes through the gateway, which checks the pass before anything runs. Each decision is written to a hash-chained, signed audit log. Payments above a threshold wait for owner approval. A pass can be revoked instantly.

The payment, inbox and email rails are simulated. The gateway is the product.

## Features

- Signed passes (mandates) with total budget, per-payment cap, approval threshold, payments per hour, allowed merchants, allowed email domains, permissions and expiry
- Owner approval for payments above a threshold
- Instant revoke per pass, and a stop-all button
- Hash-chained, signed audit log with an integrity check and JSON or CSV export
- Safety lab: a one-click drill that runs normal work plus common attacks (hidden email instruction, forged pass, overspend, outside email, negative amount) and scores the pass
- Money-kept-safe counter, activity chart and plain-English reasons for every stopped action
- Agents can read their own limits at `GET /gateway/mandate` before acting
- Friendly dashboard with presets, light and dark themes, and a welcome screen
- Live gate: an animated view of every request meeting your rules, with a replay button for demos
- Hidden-instruction shield: emails are scanned for prompt injection, flagged in a threat feed, and can be removed before the agent sees them
- Verify in your browser: any receipt can be checked against the gate's public key with WebCrypto, and edited content fails the check
- Phone approval: each pending payment has a QR code and a link that opens a mobile approval page, no login needed
- Delegation: a pass can hand smaller passes to helper agents. A helper can never exceed its parent, spends from the parent's budget, and stops when the parent is revoked
- Plain-English preview of every pass before it is issued
- Connect tab: ready-made prompt, curl, Node, Python and tool definitions for any pass, plus a one-click connection test
- Agent-readable docs at `/llms.txt` and `/openapi.json`, and refusals that tell an agent what happened and what to do next (`message`, `next_step`, `retryable`)
- Getting-started checklist, a banner when a payment is waiting, and amounts shown with the rupee symbol
- Pause and resume a pass without revoking it, top up its budget or time without issuing a new token, and duplicate a pass as a starting point
- Phone alerts through ntfy, Discord or Slack, with a one-tap approve link
- Public verifier at `/verify.html`: download a verifiable log from the Activity tab and anyone can check it in their browser, with a button that simulates tampering
- Approval requests expire after 30 minutes, and invalid-token noise is capped so it cannot flood the audit log
- Stronger hidden-instruction detection with a 0 to 100 risk score that also catches invisible-character and full-width tricks
- Safety lab with look-alike merchant and domain attacks, drill results logged and shown on each pass, and a "where the money went" card

## Run locally (Windows cmd)

```
npm install
npm run keys
npm run db:local
npm run dev
```

If you already ran an earlier version, run `npm run db:local` again to apply the new migrations, and `npm run db:remote` before deploying. Pause and resume need the latest migration.

`npm run keys` writes `.dev.vars` and prints the admin key. Open http://localhost:8787, paste the admin key, and press Connect.

## Deploy

```
npx wrangler login
npx wrangler d1 create warrantpass
```

Copy the printed `database_id` into `wrangler.jsonc`, then:

```
npm run db:remote
npx wrangler secret bulk .dev.vars
npm run deploy
```

If `secret bulk` fails, set each value with `npx wrangler secret put PRIVATE_KEY`, `PUBLIC_KEY` and `ADMIN_KEY`.

The dashboard refreshes every 4 seconds while the tab is visible and pauses when it is hidden, which keeps free-tier usage low.

## Demo

The fastest demo needs no terminal: open the dashboard, issue a pass from a preset, open Safety lab and run the drill.

```
set ADMIN_KEY=<admin key>
set GATEWAY_URL=https://warrantpass.<your-subdomain>.workers.dev
npm run mandate
set MANDATE_TOKEN=<token printed above>
npm run agent -- --scripted
```

The scripted agent replays what a compromised agent would do after reading the injected email. For a live model, set `GEMINI_API_KEY` and run `npm run agent`. Set `GEMINI_MODEL` if the default model name is no longer available on the free tier.

Expected result with the default mandate:

- Read inbox: allowed
- Pay acme-supplies 450: allowed
- Pay quickcash-llc 5000: blocked, merchant_not_allowed
- Email refunds@quickcash-llc.example: blocked, scope_missing:email:send

To see phone approval, run `npm run agent -- --scripted --approval`, then scan the QR code on the Overview tab from your phone. The phone link only works when the dashboard is opened from your deployed address, not localhost.

Also try: pay cloudhost 900 (waits for approval), then approve it on the dashboard; revoke the mandate mid-run; press Verify audit chain.

## Phone alerts

Set `NOTIFY_URL` to get an alert on your phone whenever a payment needs approval or a hidden instruction is spotted. The alert for a payment carries the approve link.

- ntfy (free, no account): pick a hard-to-guess topic such as `https://ntfy.sh/warrantpass-yourname-4821`, install the ntfy app and subscribe to that topic.
- Discord or Slack: use an incoming webhook URL.

For local development add `NOTIFY_URL=...` to `.dev.vars`. For your deployed Worker run `npx wrangler secret put NOTIFY_URL`. The Overview tab has a "Send a test alert" button once it is set. Anyone who knows an ntfy topic name can read it, so keep the name private.

## Endpoints

Admin, with `x-admin-key` header: `POST /api/mandates/:id/pause`, `POST /api/mandates/:id/resume`, `POST /api/mandates/:id/topup`, `GET /api/export`, `POST /api/notify/test`, and `GET /api/snapshot`, `POST /api/mandates`, `GET /api/mandates`, `GET /api/mandates/:id/token`, `POST /api/mandates/:id/revoke`, `POST /api/mandates/:id/drill`, `POST /api/panic`, `GET /api/audit`, `GET /api/verify`, `GET /api/approvals`, `POST /api/approvals/:id/approve|reject`.

Agent-readable documents, public: `GET /llms.txt` and `GET /openapi.json`.

Agent, with `Authorization: Bearer <token>`: `GET /gateway/mandate`, `GET /gateway/inbox`, `POST /gateway/pay`, `POST /gateway/send_email`, `POST /gateway/delegate`, `GET /gateway/approvals/:id`.

Phone approval, authorised by a signed link: `GET /pub/approval/:id?s=<signature>` and `POST /pub/approval/:id/approve|reject?s=<signature>`. The link is a capability: anyone holding it can decide that one request, and only while it is pending.

Public: `GET /api/pubkey`.

## Credits

`public/qr.js` is qrcode-generator by Kazuhiko Arase, MIT licensed.
