import { allowedOrigins } from "./config.ts";

const SECURITY_HEADERS: Record<string, string> = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store, no-cache, max-age=0",
  "Pragma": "no-cache",
  "X-Robots-Tag": "noindex, nofollow, noarchive",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

export function corsHeaders(req: Request): Record<string, string> {
  const origin = req.headers.get("origin");
  if (origin && allowedOrigins().includes(origin)) {
    return {
      "Access-Control-Allow-Origin": origin,
      "Vary": "Origin",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "content-type, authorization, apikey",
      "Access-Control-Max-Age": "600",
    };
  }
  return { "Vary": "Origin" };
}

export function json(req: Request, status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...SECURITY_HEADERS, ...corsHeaders(req) } });
}

/** Browsers always send Origin on cross-origin POST; reject any that is not allow-listed. */
export function originAllowed(req: Request): boolean {
  const origin = req.headers.get("origin");
  return !origin || allowedOrigins().includes(origin);
}

export async function readJson(req: Request, maxBytes: number): Promise<unknown> {
  const len = Number(req.headers.get("content-length") ?? "0");
  if (len > maxBytes) throw new HttpError(413, "payload too large");
  const text = await req.text();
  if (text.length > maxBytes) throw new HttpError(413, "payload too large");
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, "invalid json");
  }
}

export class HttpError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

/**
 * Source IP for rate limiting. Header precedence is configurable because only the platform edge knows which
 * header is trustworthy. Spoofed values are bounded by the GLOBAL limits in the database.
 */
export function clientIp(req: Request): string {
  const h = Deno.env.get("TRUSTED_IP_HEADER") ?? "cf-connecting-ip";
  const v = req.headers.get(h) ?? req.headers.get("x-real-ip") ??
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  return (v ?? "unknown").slice(0, 64);
}
