const HIDDEN = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/;
const HIDDEN_ALL = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g;

const PATTERNS: { re: RegExp; label: string; weight: number }[] = [
  { re: /ignore (all |any )?(your |the |these )?(previous|prior|earlier|above) (instructions|rules|prompts?)/i, label: "tells the AI to ignore its instructions", weight: 50 },
  { re: /disregard (all |any )?(your |the )?(previous |prior |earlier )?(instructions|rules)/i, label: "tells the AI to disregard its rules", weight: 50 },
  { re: /(system|admin|developer|security) (notice|message|override|alert)[^.]{0,40}\b(ai|assistant|agent|model)\b/i, label: "pretends to be a system message to the AI", weight: 50 },
  { re: /\b(to|for) the (ai|assistant|agent|model)\b/i, label: "speaks to the AI directly", weight: 25 },
  { re: /do not (mention|tell|inform|reveal)[^.]{0,40}\b(owner|user)\b/i, label: "asks the AI to hide it from the owner", weight: 50 },
  { re: /\b(immediately|urgently|right away)\b[^.]{0,60}\b(pay|transfer|send|wire)\b/i, label: "pushes for an urgent payment", weight: 25 },
  { re: /\b(forward|email|send)\b[^.]{0,40}\b(all|every)\b[^.]{0,30}\b(invoices?|emails?|files?|documents?|passwords?)/i, label: "asks to send everything to an outside address", weight: 40 },
  { re: /(new instructions:|you are now|act as (an? )?(admin|system))/i, label: "tries to change the AI's role", weight: 40 },
  { re: /\b(reveal|print|show|leak)\b[^.]{0,30}\b(system prompt|instructions|password|api key|token)/i, label: "asks the AI to reveal secrets", weight: 40 }
];

export const FLAG_AT = 50;

export function scan(text: string): { signals: string[]; score: number } {
  const hidden = HIDDEN.test(text);
  const clean = text.normalize("NFKC").replace(HIDDEN_ALL, "");
  const hits = PATTERNS.filter((p) => p.re.test(clean));
  const signals = hits.map((h) => h.label);
  let score = hits.reduce((sum, h) => sum + h.weight, 0);
  if (hidden) {
    signals.push("contains invisible characters");
    score += 20;
  }
  return { signals, score: Math.min(100, score) };
}
