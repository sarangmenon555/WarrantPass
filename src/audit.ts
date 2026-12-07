import type { Env } from "./types";
import { sha256Hex, sign, verify } from "./crypto";

export const GENESIS = "0".repeat(64);

export interface AuditInput {
  mandate_id?: string | null;
  agent?: string | null;
  action: string;
  decision: "allowed" | "blocked" | "pending";
  reason?: string | null;
  detail?: unknown;
}

export async function logAction(env: Env, input: AuditInput) {
  let lastError: unknown;
  for (let attempt = 0; attempt < 12; attempt++) {
    if (attempt > 0) await new Promise((r) => setTimeout(r, Math.random() * 25));
    const last = await env.DB.prepare("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").first<{ hash: string }>();
    const prev = last?.hash ?? GENESIS;
    const ts = Date.now();
    const body = JSON.stringify({
      ts,
      mandate_id: input.mandate_id ?? null,
      agent: input.agent ?? null,
      action: input.action,
      decision: input.decision,
      reason: input.reason ?? null,
      detail: input.detail ?? null
    });
    const hash = await sha256Hex(prev + body);
    const sig = await sign(env, hash);
    try {
      await env.DB.prepare(
        "INSERT INTO audit (mandate_id, agent, action, decision, reason, body, prev_hash, hash, sig, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
      )
        .bind(input.mandate_id ?? null, input.agent ?? null, input.action, input.decision, input.reason ?? null, body, prev, hash, sig, ts)
        .run();
      return { hash, sig };
    } catch (e) {
      lastError = e;
    }
  }
  throw lastError;
}

export async function verifyChain(env: Env) {
  const { results } = await env.DB.prepare("SELECT seq, body, prev_hash, hash, sig FROM audit ORDER BY seq ASC").all<{
    seq: number;
    body: string;
    prev_hash: string;
    hash: string;
    sig: string;
  }>();
  let expectedPrev = GENESIS;
  for (const row of results) {
    if (row.prev_hash !== expectedPrev) return { ok: false, count: results.length, broken_at: row.seq, reason: "chain_link" };
    if ((await sha256Hex(row.prev_hash + row.body)) !== row.hash) return { ok: false, count: results.length, broken_at: row.seq, reason: "hash_mismatch" };
    if (!(await verify(env, row.hash, row.sig))) return { ok: false, count: results.length, broken_at: row.seq, reason: "bad_signature" };
    expectedPrev = row.hash;
  }
  return { ok: true, count: results.length, broken_at: null, reason: null };
}
