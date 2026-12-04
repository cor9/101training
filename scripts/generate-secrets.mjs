#!/usr/bin/env node
// Prints fresh random secrets for the Edge Functions. Output goes to your terminal ONLY: nothing is written to disk.
// Paste each value into Supabase Dashboard > Edge Functions > Secrets (or `supabase secrets set NAME=value`), then clear your scrollback.
import { randomBytes } from "node:crypto";
const b64 = (n) => randomBytes(n).toString("base64");
const encKey = b64(32);
console.log("# CA101 Graduate Credentials: generated secrets (store ONLY in Supabase Edge Function secrets)\n");
console.log("TOKEN_HMAC_KEY=" + b64(32));
console.log("IP_HMAC_KEY=" + b64(32));
console.log(`TOKEN_ENC_KEYS={"k1":"${encKey}"}`);
console.log("TOKEN_ENC_ACTIVE=k1");
console.error("\nWARNING: TOKEN_HMAC_KEY cannot be rotated without reissuing every credential (all digests change).");
console.error("Back these values up in a password manager: losing TOKEN_HMAC_KEY invalidates all issued links; losing TOKEN_ENC_KEYS prevents re-copying existing links.");
