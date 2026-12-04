import postgres from "postgres";
import { dbUrl } from "./config.ts";

export type ApiRole = "ca101_verify" | "ca101_admin_api";
const ROLES: ReadonlySet<string> = new Set(["ca101_verify", "ca101_admin_api"]);

let client: ReturnType<typeof postgres> | null = null;
function sql() {
  // prepare:false keeps this compatible with Supabase's transaction pooler.
  client ??= postgres(dbUrl(), { max: 3, prepare: false, idle_timeout: 20, connect_timeout: 10, onnotice: () => {} });
  return client;
}

// deno-lint-ignore no-explicit-any
export type Tx = any;

/** Runs fn in a transaction as a least-privilege role. The role name comes from a fixed allow-list. */
export async function withRole<T>(role: ApiRole, fn: (tx: Tx) => Promise<T>): Promise<T> {
  if (!ROLES.has(role)) throw new Error("invalid role");
  return await sql().begin(async (tx) => {
    await tx.unsafe(`set local role ${role}`);
    return await fn(tx);
  }) as T;
}

export async function closeDb() {
  if (client) { await client.end({ timeout: 2 }); client = null; }
}

export function pgCode(err: unknown): string {
  return typeof err === "object" && err !== null && "code" in err ? String((err as { code: unknown }).code) : "";
}
export function pgConstraint(err: unknown): string {
  return typeof err === "object" && err !== null && "constraint_name" in err
    ? String((err as { constraint_name: unknown }).constraint_name ?? "") : "";
}
export function pgMessage(err: unknown): string {
  return typeof err === "object" && err !== null && "message" in err ? String((err as { message: unknown }).message) : "";
}
