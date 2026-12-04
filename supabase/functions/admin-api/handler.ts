// PRIVATE administrative API. Every request must carry a valid Supabase Auth access token for a user who is
// listed in ca101_grad.admins. Authorization is enforced here AND again inside each SQL function.
import { allowedOrigins as _a, encKeys, keyBytes, linkBase } from "../_shared/config.ts";
import { decryptToken, encryptToken, fromB64Url, generateReference, generateToken, hmacSha256 } from "../_shared/crypto.ts";
import { pgCode, pgConstraint, pgMessage, withRole } from "../_shared/db.ts";
import type { Tx } from "../_shared/db.ts";
import { corsHeaders, HttpError, json, originAllowed, readJson } from "../_shared/http.ts";
import { verifyAccessToken } from "../_shared/jwt.ts";

void _a;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function uuid(v: unknown): string {
  if (typeof v !== "string" || !UUID_RE.test(v)) throw new HttpError(400, "invalid id");
  return v;
}
function str(v: unknown, max: number, nullable = false): string | null {
  if (v === null || v === undefined) { if (nullable) return null; throw new HttpError(400, "missing field"); }
  if (typeof v !== "string" || v.length > max) throw new HttpError(400, "invalid field");
  return v;
}

const CONSTRAINT_MESSAGES: Record<string, string> = {
  graduates_display_requires_guardian: "Public display of a minor's name requires documented guardian authorization.",
  graduates_display_requires_name: "A professional display name is required before public display can be authorized.",
  graduates_guardian_note_required: "Record where the guardian authorization is documented (no personal details).",
  graduates_display_name_len: "Display name must be 1-100 characters.",
  graduates_internal_name_len: "Name must be 1-200 characters.",
  graduates_guardian_note_len: "Guardian authorization note must be 300 characters or fewer.",
};

function mapError(req: Request, e: unknown): Response {
  if (e instanceof HttpError) return json(req, e.status, { error: e.message });
  const code = pgCode(e);
  if (code === "42501") return json(req, 403, { error: "forbidden" });
  if (code === "CA400" || code === "22007" || code === "22P02" || code === "22008") return json(req, 400, { error: code.startsWith("CA") ? pgMessage(e) : "invalid value" });
  if (code === "23514") return json(req, 400, { error: CONSTRAINT_MESSAGES[pgConstraint(e)] ?? "value rejected by validation" });
  if (code === "CA404") return json(req, 404, { error: pgMessage(e) });
  if (code === "CA409") return json(req, 409, { error: pgMessage(e) });
  if (code === "CA422") return json(req, 422, { error: pgMessage(e) });
  console.error("admin_error", e instanceof Error ? e.name : "unknown", code);   // class + SQLSTATE only
  return json(req, 500, { error: "internal error" });
}

async function newCredentialMaterial(reference?: string) {
  const token = generateToken();
  const ref = reference ?? generateReference();
  const digest = await hmacSha256(keyBytes("TOKEN_HMAC_KEY"), token);
  const { activeId, keys } = encKeys();
  const enc = await encryptToken(keys[activeId], token, ref);
  return { token, reference: ref, digest, enc, keyId: activeId };
}
const linkFor = (token: string) => `${linkBase()}#t=${token}`;

export async function handler(req: Request): Promise<Response> {
  if (req.method === "OPTIONS") {
    return originAllowed(req) && req.headers.get("origin")
      ? new Response(null, { status: 204, headers: corsHeaders(req) }) : new Response(null, { status: 403 });
  }
  if (req.method !== "POST") return json(req, 405, { error: "method not allowed" });
  if (!originAllowed(req)) return json(req, 403, { error: "forbidden" });

  let actor: string;
  try {
    actor = await verifyAccessToken(req.headers.get("authorization"));
  } catch {
    return json(req, 401, { error: "unauthorized" });
  }

  try {
    const body = await readJson(req, 16 * 1024) as Record<string, unknown>;
    const action = String(body?.action ?? "");
    const run = <T>(fn: (tx: Tx) => Promise<T>) => withRole("ca101_admin_api", fn);

    switch (action) {
      case "whoami":
        return json(req, 200, await run(async (tx) => (await tx`select ca101_grad.admin_whoami(${actor}::uuid) as r`)[0].r));
      case "list":
        return json(req, 200, { graduates: await run(async (tx) => (await tx`select ca101_grad.admin_list_graduates(${actor}::uuid) as r`)[0].r) });
      case "get": {
        const id = uuid(body.id);
        return json(req, 200, await run(async (tx) => (await tx`select ca101_grad.admin_get_graduate(${actor}::uuid, ${id}::uuid) as r`)[0].r));
      }
      case "create": {
        const name = str(body.internal_name, 200)!;
        const display = str(body.public_display_name, 100, true);
        const minor = body.is_minor === undefined ? true : body.is_minor === true;
        const date = str(body.achievement_date, 10, true);
        return json(req, 201, await run(async (tx) =>
          (await tx`select ca101_grad.admin_create_graduate(${actor}::uuid, ${name}, ${display}, ${minor}, ${date}::date) as r`)[0].r));
      }
      case "update": {
        const id = uuid(body.id);
        if (typeof body.patch !== "object" || body.patch === null || Array.isArray(body.patch)) throw new HttpError(400, "invalid patch");
        const patch = JSON.stringify(body.patch);
        return json(req, 200, await run(async (tx) =>
          (await tx`select ca101_grad.admin_update_graduate(${actor}::uuid, ${id}::uuid, ${patch}::text::jsonb) as r`)[0].r));
      }
      case "issue": {
        const id = uuid(body.id);
        for (let attempt = 0; attempt < 5; attempt++) {
          const m = await newCredentialMaterial();
          try {
            const r = await run(async (tx) =>
              (await tx`select ca101_grad.admin_issue_credential(${actor}::uuid, ${id}::uuid, ${m.reference}, ${m.digest}, ${m.enc}, ${m.keyId}) as r`)[0].r);
            return json(req, 201, { reference: m.reference, link: linkFor(m.token), credential_id: r.credential_id });
          } catch (e) {
            if (pgCode(e) === "23505" && pgConstraint(e) === "credentials_reference_key") continue;   // astronomically rare: retry with a fresh reference
            throw e;
          }
        }
        throw new Error("could not allocate reference");
      }
      case "reissue": {
        const id = uuid(body.id);
        const reason = str(body.reason, 500)!;
        const ref = await run(async (tx) => (await tx`select ca101_grad.admin_get_graduate(${actor}::uuid, ${id}::uuid) as r`)[0].r.credential_reference as string | null);
        if (!ref) throw new HttpError(404, "no credential for this graduate");
        const m = await newCredentialMaterial(ref);   // reference is stable across reissues; only the token rotates
        const r = await run(async (tx) =>
          (await tx`select ca101_grad.admin_reissue_credential(${actor}::uuid, ${id}::uuid, ${m.digest}, ${m.enc}, ${m.keyId}, ${reason}) as r`)[0].r);
        return json(req, 200, { reference: r.reference, link: linkFor(m.token) });
      }
      case "revoke": {
        const id = uuid(body.id);
        const reason = str(body.reason, 500)!;
        return json(req, 200, await run(async (tx) =>
          (await tx`select ca101_grad.admin_revoke_credential(${actor}::uuid, ${id}::uuid, ${reason}) as r`)[0].r));
      }
      case "get_link": {
        const id = uuid(body.id);
        const blob = await run(async (tx) => (await tx`select ca101_grad.admin_get_token_blob(${actor}::uuid, ${id}::uuid) as r`)[0].r);
        const { keys } = encKeys();
        const key = keys[blob.enc_key_id];
        if (!key) throw new HttpError(409, "encryption key for this link is no longer configured; reissue the credential");
        const token = await decryptToken(key, Uint8Array.from(atob(blob.enc_token), (c) => c.charCodeAt(0)), blob.reference);
        return json(req, 200, { reference: blob.reference, link: linkFor(token) });
      }
      case "history": {
        const id = body.id === undefined || body.id === null ? null : uuid(body.id);
        return json(req, 200, { events: await run(async (tx) => (await tx`select ca101_grad.admin_history(${actor}::uuid, ${id}::uuid, 300) as r`)[0].r) });
      }
      case "export":
        return json(req, 200, { records: await run(async (tx) => (await tx`select ca101_grad.admin_export(${actor}::uuid) as r`)[0].r) });
      case "verify_audit":
        return json(req, 200, await run(async (tx) => (await tx`select ca101_grad.admin_verify_audit_chain(${actor}::uuid) as r`)[0].r));
      default:
        throw new HttpError(400, "unknown action");
    }
  } catch (e) {
    return mapError(req, e);
  }
}

void fromB64Url;
