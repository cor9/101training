// Central, fail-closed configuration. Secrets come ONLY from Edge Function secrets (never from the browser or the repo).
export function env(name: string): string | undefined {
  const v = Deno.env.get(name);
  return v === undefined || v === "" ? undefined : v;
}

export function required(name: string): string {
  const v = env(name);
  if (!v) throw new Error(`missing configuration: ${name}`);
  return v;
}

function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function keyBytes(name: string, minBytes = 32): Uint8Array {
  const k = b64ToBytes(required(name));
  if (k.length < minBytes) throw new Error(`${name} must be at least ${minBytes} bytes`);
  return k;
}

export function encKeys(): { activeId: string; keys: Record<string, Uint8Array> } {
  const parsed = JSON.parse(required("TOKEN_ENC_KEYS")) as Record<string, string>;
  const keys: Record<string, Uint8Array> = {};
  for (const [id, v] of Object.entries(parsed)) {
    const b = b64ToBytes(v);
    if (b.length !== 32) throw new Error(`TOKEN_ENC_KEYS.${id} must be 32 bytes`);
    keys[id] = b;
  }
  const activeId = required("TOKEN_ENC_ACTIVE");
  if (!keys[activeId]) throw new Error("TOKEN_ENC_ACTIVE does not name a key in TOKEN_ENC_KEYS");
  return { activeId, keys };
}

export function allowedOrigins(): string[] {
  return (env("ALLOWED_ORIGINS") ?? "https://101training.childactor101.com")
    .split(",").map((s) => s.trim()).filter(Boolean);
}

export function linkBase(): string {
  return env("VERIFY_LINK_BASE") ?? "https://101training.childactor101.com/verify/";
}

/** Public verification is OFF unless explicitly enabled. */
export function verifyEnabled(): boolean {
  return env("VERIFY_ENABLED") === "true";
}

export function dbUrl(): string {
  return env("CA101_DB_URL") ?? required("SUPABASE_DB_URL");
}
