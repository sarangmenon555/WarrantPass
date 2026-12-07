import type { Env, MandateClaims } from "./types";
import { b64u, fromB64u, sign, verify } from "./crypto";

const encoder = new TextEncoder();

export async function issueToken(env: Env, claims: MandateClaims): Promise<string> {
  const payload = b64u(encoder.encode(JSON.stringify(claims)));
  const sig = await sign(env, payload);
  return `${payload}.${sig}`;
}

export async function parseToken(env: Env, token: string): Promise<MandateClaims | null> {
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  if (!(await verify(env, payload, sig))) return null;
  try {
    return JSON.parse(new TextDecoder().decode(fromB64u(payload))) as MandateClaims;
  } catch {
    return null;
  }
}
