const enc = new TextEncoder();

export function toB64Url(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function fromB64Url(s: string): Uint8Array {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
export function toHex(b: Uint8Array): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export async function hmacSha256(key: Uint8Array, data: string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", new Uint8Array(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
}

/** 192-bit random verification token, base64url (32 chars). */
export function generateToken(): string {
  return toB64Url(crypto.getRandomValues(new Uint8Array(24)));
}
export const TOKEN_RE = /^[A-Za-z0-9_-]{32}$/;

// Crockford base32 (no I, L, O, U). 32 symbols => `byte & 31` is unbiased.
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/** Human-readable reference, e.g. CA101-7K4Q-X9MD-2WBT (60 bits; an identifier, NOT a credential). */
export function generateReference(): string {
  const b = crypto.getRandomValues(new Uint8Array(12));
  const c = [...b].map((x) => CROCKFORD[x & 31]).join("");
  return `CA101-${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8, 12)}`;
}

// AES-256-GCM. Layout: 0x01 | 12-byte IV | ciphertext+tag. AAD binds the blob to its credential reference.
export async function encryptToken(key: Uint8Array, plaintext: string, aad: string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", new Uint8Array(key), "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(aad) }, k, enc.encode(plaintext)));
  const out = new Uint8Array(1 + 12 + ct.length);
  out[0] = 1; out.set(iv, 1); out.set(ct, 13);
  return out;
}
export async function decryptToken(key: Uint8Array, blob: Uint8Array, aad: string): Promise<string> {
  if (blob[0] !== 1) throw new Error("unsupported blob version");
  const k = await crypto.subtle.importKey("raw", new Uint8Array(key), "AES-GCM", false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(1, 13), additionalData: enc.encode(aad) }, k, blob.slice(13));
  return new TextDecoder().decode(pt);
}
