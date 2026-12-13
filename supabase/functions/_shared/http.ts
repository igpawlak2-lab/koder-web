import { createClient, type SupabaseClient, type User } from "https://esm.sh/@supabase/supabase-js@2.49.1";
import { InvalidAccountCodeError, normalizeAccountCode } from "./account-code.ts";

export type AppRole = "user" | "vip" | "moderator" | "owner" | "admin2" | "kody";

export interface Profile {
  id: string;
  account_code: string;
  account_code_normalized: string;
  display_name: string;
  role: AppRole;
  visual_preset: string;
  theme_color: string;
  background_color: string;
  button_color: string;
  is_test_account: boolean;
  expires_at: string | null;
  disabled_at: string | null;
  created_at: string;
}

export interface Actor {
  user: User;
  profile: Profile;
  service: SupabaseClient;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string) {
    super(code);
  }
}

function requiredEnv(name: string): string {
  const value = Deno.env.get(name);
  if (!value) throw new ApiError(503, "server_configuration_incomplete");
  return value;
}

export function serviceClient(): SupabaseClient {
  return createClient(requiredEnv("SUPABASE_URL"), requiredEnv("SUPABASE_SERVICE_ROLE_KEY"), {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}

export function publicClient(): SupabaseClient {
  return createClient(requiredEnv("SUPABASE_URL"), requiredEnv("SUPABASE_ANON_KEY"), {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}

function allowedOrigins(): string[] {
  return (Deno.env.get("ALLOWED_ORIGINS") || "")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);
}

function corsHeaders(request: Request): HeadersInit {
  const origin = request.headers.get("origin");
  const allowOrigin = origin && allowedOrigins().includes(origin) ? origin : "";
  return {
    "Access-Control-Allow-Headers": "authorization, apikey, x-client-info, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Max-Age": "600",
    "Vary": "Origin",
    ...(allowOrigin ? { "Access-Control-Allow-Origin": allowOrigin } : {}),
  };
}

export async function serve(
  request: Request,
  handler: (request: Request) => Promise<Response>,
): Promise<Response> {
  const headers = corsHeaders(request);
  const origin = request.headers.get("origin");
  if (origin && allowedOrigins().length === 0) {
    return Response.json({ error: "allowed_origins_not_configured" }, { status: 503, headers });
  }
  if (origin && !allowedOrigins().includes(origin)) {
    return Response.json({ error: "origin_not_allowed" }, { status: 403, headers });
  }
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
  if (request.method !== "POST") {
    return Response.json({ error: "method_not_allowed" }, { status: 405, headers });
  }
  try {
    const response = await handler(request);
    for (const [key, value] of Object.entries(headers)) response.headers.set(key, value);
    return response;
  } catch (error) {
    if (error instanceof ApiError) {
      return Response.json({ error: error.code }, { status: error.status, headers });
    }
    if (error instanceof InvalidAccountCodeError) {
      return Response.json({ error: "invalid_account_code" }, { status: 400, headers });
    }
    console.error("KODER Edge Function failed.");
    return Response.json({ error: "internal_error" }, { status: 500, headers });
  }
}

export function json(data: unknown, status = 200): Response {
  return Response.json(data, { status });
}

export async function readJson(request: Request, maxBytes = 16_384): Promise<Record<string, unknown>> {
  const contentLength = Number(request.headers.get("content-length") || 0);
  if (contentLength > maxBytes) throw new ApiError(413, "request_too_large");
  const text = await request.text();
  if (new TextEncoder().encode(text).length > maxBytes) throw new ApiError(413, "request_too_large");
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new ApiError(400, "invalid_request");
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new ApiError(400, "invalid_request");
  }
  return body as Record<string, unknown>;
}

function verifiedTokenPayload(token: string): Record<string, unknown> {
  try {
    const payload = token.split(".")[1];
    if (!payload) throw new Error("invalid");
    const normalized = payload.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=")));
  } catch {
    throw new ApiError(401, "invalid_session");
  }
}

export async function requireActor(
  request: Request,
  allowedRoles: AppRole[],
  requireStepUp = false,
): Promise<Actor> {
  const authorization = request.headers.get("authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) throw new ApiError(401, "authentication_required");

  const userClient = createClient(requiredEnv("SUPABASE_URL"), requiredEnv("SUPABASE_ANON_KEY"), {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: { user }, error: authError } = await userClient.auth.getUser(match[1]);
  if (authError || !user) throw new ApiError(401, "invalid_session");

  const service = serviceClient();
  const { data: profile, error: profileError } = await service
    .from("profiles")
    .select("id,account_code,account_code_normalized,display_name,role,visual_preset,theme_color,background_color,button_color,is_test_account,expires_at,disabled_at,created_at")
    .eq("id", user.id)
    .maybeSingle();
  if (profileError) throw profileError;
  if (!profile || profile.disabled_at || (profile.expires_at && Date.parse(profile.expires_at) <= Date.now())) {
    throw new ApiError(401, "account_unavailable");
  }
  if (!allowedRoles.includes(profile.role as AppRole)) throw new ApiError(403, "forbidden");
  if (requireStepUp && verifiedTokenPayload(match[1]).aal !== "aal2") {
    throw new ApiError(403, "step_up_required");
  }
  return { user, profile: profile as Profile, service };
}

export async function audit(
  service: SupabaseClient,
  actor: Profile,
  action: string,
  target?: Pick<Profile, "id" | "account_code">,
  details: Record<string, unknown> = {},
): Promise<void> {
  const { error } = await service.from("audit_events").insert({
    actor_id: actor.id,
    actor_role: actor.role,
    action,
    target_id: target?.id ?? null,
    target_account_code: target?.account_code ?? null,
    details,
  });
  if (error) throw error;
}

async function hmacRateKey(scope: string, value: string): Promise<string> {
  const pepper = requiredEnv("RATE_LIMIT_PEPPER");
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pepper),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${scope}:${value}`));
  return [...new Uint8Array(signature)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function enforceAuthRateLimit(
  request: Request,
  service: SupabaseClient,
  normalizedCode: string,
): Promise<void> {
  const clientIp = request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-forwarded-for")?.split(",")[0].trim() ||
    "unknown";
  const buckets = [
    { key: await hmacRateKey("ip", clientIp), limit: 20 },
    { key: await hmacRateKey("account", normalizeAccountCode(normalizedCode)), limit: 8 },
  ];
  for (const bucket of buckets) {
    const { data, error } = await service.rpc("consume_rate_limit", {
      p_bucket_key: bucket.key,
      p_limit: bucket.limit,
      p_window_seconds: 900,
    });
    if (error) throw error;
    if (data !== true) throw new ApiError(429, "too_many_attempts");
  }
}

export function randomToken(byteLength = 32): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function hashRecoveryToken(salt: string, token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${salt}:${token}`));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqual(left: string, right: string): boolean {
  const a = new TextEncoder().encode(left);
  const b = new TextEncoder().encode(right);
  let mismatch = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index++) mismatch |= (a[index] || 0) ^ (b[index] || 0);
  return mismatch === 0;
}

export async function createRecoveryCode(
  service: SupabaseClient,
  userId: string,
  createdBy: string | null,
  rotateExisting = false,
  auditContext?: { actorId: string; actorRole: string; action: string },
): Promise<{ id: string; code: string }> {
  const code = randomToken(32);
  const salt = randomToken(16);
  const tokenHash = await hashRecoveryToken(salt, code);
  const expiresAt = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();
  const { data, error } = await service.rpc("store_recovery_code", {
    p_user_id: userId,
    p_created_by: createdBy,
    p_token_hash: tokenHash,
    p_salt: salt,
    p_expires_at: expiresAt,
    p_rotate_existing: rotateExisting,
    p_actor_id: auditContext?.actorId ?? null,
    p_actor_role: auditContext?.actorRole ?? null,
    p_action: auditContext?.action ?? null,
  });
  if (error?.message.includes("active recovery code limit reached")) {
    throw new ApiError(409, "recovery_code_limit");
  }
  if (error) throw error;
  return { id: data as string, code };
}
