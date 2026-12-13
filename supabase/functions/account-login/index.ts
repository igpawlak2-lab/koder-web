import { normalizeAccountCode, validateAccountCode } from "../_shared/account-code.ts";
import {
  ApiError,
  audit,
  enforceAuthRateLimit,
  json,
  publicClient,
  readJson,
  serviceClient,
  serve,
} from "../_shared/http.ts";

Deno.serve((request) => serve(request, async (req) => {
  const body = await readJson(req);
  const accountCode = validateAccountCode(body.accountCode);
  const normalizedCode = normalizeAccountCode(accountCode);
  const password = typeof body.password === "string" ? body.password : "";
  if (!password || password.length > 256) throw new ApiError(400, "invalid_credentials");

  const service = serviceClient();
  await enforceAuthRateLimit(req, service, normalizedCode);
  const { data: profile, error: profileError } = await service
    .from("profiles")
    .select("id,auth_email,account_code,account_code_normalized,display_name,role,visual_preset,theme_color,background_color,button_color,is_test_account,expires_at,disabled_at,created_at")
    .eq("account_code_normalized", normalizedCode)
    .maybeSingle();
  if (profileError) throw profileError;

  let attemptedPasswordCheck = false;
  if (profile && !profile.disabled_at && (!profile.expires_at || Date.parse(profile.expires_at) > Date.now())) {
    attemptedPasswordCheck = true;
    const { data, error } = await publicClient().auth.signInWithPassword({
      email: profile.auth_email,
      password,
    });
    if (!error && data.session) {
      await audit(service, profile, "account.login", profile, { outcome: "success" });
      return json({
        access_token: data.session.access_token,
        refresh_token: data.session.refresh_token,
        expires_in: data.session.expires_in,
        token_type: data.session.token_type,
      });
    }
  }
  if (!attemptedPasswordCheck) {
    await publicClient().auth.signInWithPassword({
      email: `unknown-${crypto.randomUUID()}@accounts.invalid`,
      password: `invalid-${crypto.randomUUID()}`,
    });
  }

  const { error: auditError } = await service.from("audit_events").insert({
    actor_id: null,
    actor_role: "system",
    action: "account.login_failed",
    target_id: profile?.id || null,
    target_account_code: profile?.account_code || null,
    details: { outcome: "failure" },
  });
  if (auditError) throw auditError;
  throw new ApiError(401, "invalid_credentials");
}));
