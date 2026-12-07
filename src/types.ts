export interface Env {
  DB: D1Database;
  PRIVATE_KEY: string;
  PUBLIC_KEY: string;
  ADMIN_KEY: string;
  NOTIFY_URL?: string;
}

export interface MandateClaims {
  v: 1;
  mid: string;
  agent: string;
  purpose: string;
  max: number;
  per_tx: number;
  approve_over: number;
  max_per_hour: number;
  delegate: boolean;
  strip_injections: boolean;
  merchants: string[];
  scopes: string[];
  recipients: string[];
  iat: number;
  exp: number;
  parent?: string;
}

export interface MandateRow {
  id: string;
  agent: string;
  payload: string;
  max_amount: number;
  spent: number;
  revoked: number;
  paused: number;
  expires_at: number;
  created_at: number;
}
