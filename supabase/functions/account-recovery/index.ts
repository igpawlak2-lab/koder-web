import { normalizeAccountCode, validateAccountCode } from "../_shared/account-code.ts";
import {
  ApiError,
  constantTimeEqual,
  enforceAuthRateLimit,
  hashRecoveryToken,
  json,
  readJson,
  serviceClient,
  serve,
} from "../_shared/http.ts";

Deno.serve((request) => serve(request, async (req) => {
  const body = await readJson(req);
  const normalizedCode = normalizeAccountCode(validateAccountCode(body.accountCode));
  const recoveryCode = typeof body.recoveryCode === "string" ? body.recoveryCode.trim() : "";
  const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";
  if (!recoveryCode || recoveryCode.length > 256 || newPassword.length < 8 || newPassword.length > 256) {
    throw new ApiError(400, "invalid_recovery_request");
  }

  const service = serviceClient();
  await enforceAuthRateLimit(req, service, normalizedCode);
  const { data: profile, error: profileError } = await service
    .from("profiles")
    .select("id,account_code,account_code_normalized,display_name,role,visual_preset,theme_color,background_color,button_color,is_test_account,expires_at,disabled_at,created_at")
    .eq("account_code_normalized", normalizedCode)
    .maybeSingle();
  if (profileError) throw profileError;
  if (!profile || profile.disabled_at || (profile.expires_at && Date.parse(profile.expires_at) <= Date.now())) {
    throw new ApiError(401, "recovery_not_available");
  }

  const { data: codes, error: codesError } = await service
    .from("recovery_codes")
    .select("id,salt,token_hash")
    .eq("user_id", profile.id)
    .is("used_at", null)
    .is("revoked_at", null)
    .gt("expires_at", new Date().toISOString());
  if (codesError) throw codesError;

  let matchedCode: { id: string; hash: string } | null = null;
  for (const candidate of codes || []) {
    const candidateHash = await hashRecoveryToken(candidate.salt, recoveryCode);
    if (constantTimeEqual(candidateHash, candidate.token_hash)) {
      matchedCode = { id: candidate.id, hash: candidateHash };
      break;
    }
  }
  if (!matchedCode) throw new ApiError(401, "recovery_not_available");

  const { data: consumed, error: consumeError } = await service.rpc("consume_recovery_code", {
    p_user_id: profile.id,
    p_code_id: matchedCode.id,
    p_token_hash: matchedCode.hash,
  });
  if (consumeError) throw consumeError;
  if (consumed !== true) throw new ApiError(401, "recovery_not_available");

  const { error: updateError } = await service.auth.admin.updateUserById(profile.id, { password: newPassword });
  if (updateError) throw updateError;
  const { error: revokeError } = await service.rpc("revoke_user_sessions", { p_user_id: profile.id });
  if (revokeError) throw revokeError;
  const { error: auditError } = await service.from("audit_events").insert({
    actor_id: null,
    actor_role: "recovery",
    action: "account.password_recovered",
    target_id: profile.id,
    target_account_code: profile.account_code,
    details: { recovery_code_id: matchedCode.id },
  });
  if (auditError) throw auditError;
  return json({ ok: true });
}));
