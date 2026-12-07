import type { Env } from "./types";

const encoder = new TextEncoder();

export function b64u(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64u(s: string): Uint8Array {
  const p = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(p);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Hex(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", encoder.encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

let cached: { priv: CryptoKey; pub: CryptoKey } | null = null;

async function getKeys(env: Env) {
  if (!cached) {
    const algo = { name: "Ed25519" } as any;
    const priv = await crypto.subtle.importKey("pkcs8", fromB64u(env.PRIVATE_KEY), algo, false, ["sign"]);
    const pub = await crypto.subtle.importKey("spki", fromB64u(env.PUBLIC_KEY), algo, true, ["verify"]);
    cached = { priv, pub };
  }
  return cached;
}

export async function sign(env: Env, message: string): Promise<string> {
  const { priv } = await getKeys(env);
  const sig = await crypto.subtle.sign({ name: "Ed25519" } as any, priv, encoder.encode(message));
  return b64u(sig);
}

export async function verify(env: Env, message: string, signature: string): Promise<boolean> {
  try {
    const { pub } = await getKeys(env);
    return await crypto.subtle.verify({ name: "Ed25519" } as any, pub, fromB64u(signature), encoder.encode(message));
  } catch {
    return false;
  }
}
