import { isReservedAccountCode, normalizeAccountCode, validateAccountCode } from "../_shared/account-code.ts";
import {
  ApiError,
  audit,
  createRecoveryCode,
  enforceAuthRateLimit,
  json,
  readJson,
  serviceClient,
  serve,
} from "../_shared/http.ts";

Deno.serve((request) => serve(request, async (req) => {
  const body = await readJson(req);
  const accountCode = validateAccountCode(body.accountCode);
  const normalizedCode = normalizeAccountCode(accountCode);
  const displayName = typeof body.displayName === "string" ? body.displayName.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";

  if ([...displayName].length < 2 || [...displayName].length > 32) {
    throw new ApiError(400, "invalid_display_name");
  }
  if (password.length < 8 || password.length > 256) {
    throw new ApiError(400, "invalid_password");
  }
  if (isReservedAccountCode(accountCode)) throw new ApiError(409, "account_code_reserved");

  const service = serviceClient();
  await enforceAuthRateLimit(req, service, normalizedCode);
  const { data: existing, error: lookupError } = await service
    .from("profiles")
    .select("id")
    .eq("account_code_normalized", normalizedCode)
    .maybeSingle();
  if (lookupError) throw lookupError;
  if (existing) throw new ApiError(409, "account_code_unavailable");

  const internalEmail = `koder-${crypto.randomUUID()}@accounts.invalid`;
  const { data: created, error: createError } = await service.auth.admin.createUser({
    email: internalEmail,
    password,
    email_confirm: true,
    user_metadata: { account_code: accountCode, display_name: displayName },
  });
  if (createError || !created.user) {
    throw new ApiError(409, "account_code_unavailable");
  }

  try {
    const { data: profile, error: profileError } = await service
      .from("profiles")
      .select("id,account_code,account_code_normalized,display_name,role,visual_preset,theme_color,background_color,button_color,is_test_account,expires_at,disabled_at,created_at")
      .eq("id", created.user.id)
      .single();
    if (profileError || !profile) throw profileError || new Error("profile_missing");

    const recovery = await createRecoveryCode(service, profile.id, profile.id);
    await audit(service, profile, "account.created", profile, { source: "public_signup" });
    return json({
      ok: true,
      profile,
      recoveryCode: recovery.code,
      recoveryCodeExpiresAt: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
    }, 201);
  } catch (error) {
    const { error: cleanupError } = await service.auth.admin.deleteUser(created.user.id);
    if (cleanupError) {
      console.error("KODER signup cleanup failed.");
      throw new ApiError(500, "account_signup_cleanup_failed");
    }
    throw error;
  }
}));
