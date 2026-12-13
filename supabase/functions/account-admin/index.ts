import { isReservedAccountCode, normalizeAccountCode } from "../_shared/account-code.ts";
import {
  ApiError,
  audit,
  json,
  randomToken,
  readJson,
  requireActor,
  serviceClient,
  serve,
} from "../_shared/http.ts";

const ADMIN_ROLES = ["admin2", "owner"] as const;
const MANAGEABLE_ROLES = ["user", "vip", "moderator"];
const TEST_ACCOUNT_TTL_MS = 20 * 60 * 1000;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

async function findManageableTarget(service: ReturnType<typeof serviceClient>, targetId: string) {
  if (!UUID_PATTERN.test(targetId)) throw new ApiError(400, "invalid_target");
  const { data: target, error } = await service
    .from("profiles")
    .select("id,account_code,account_code_normalized,display_name,role,visual_preset,theme_color,background_color,button_color,is_test_account,expires_at,disabled_at,created_at")
    .eq("id", targetId)
    .maybeSingle();
  if (error) throw error;
  if (
    !target || target.disabled_at || target.role === "owner" || target.role === "admin2" ||
    target.role === "kody" || isReservedAccountCode(target.account_code) ||
    (!MANAGEABLE_ROLES.includes(target.role) && !target.is_test_account)
  ) {
    throw new ApiError(404, "account_unavailable");
  }
  return target;
}

Deno.serve((request) => serve(request, async (req) => {
  const actor = await requireActor(req, [...ADMIN_ROLES], true);
  const body = await readJson(req);
  const action = body.action;

  if (action === "list_accounts") {
    const { data, error } = await actor.service
      .from("profiles")
      .select("id,account_code,display_name,role,is_test_account,expires_at,disabled_at,created_at")
      .in("role", [...MANAGEABLE_ROLES])
      .order("created_at", { ascending: false });
    if (error) throw error;
    return json({ accounts: data || [] });
  }

  if (action === "set_announcement") {
    const content = typeof body.content === "string" ? body.content.trim() : "";
    if (content.length > 1000) throw new ApiError(400, "announcement_too_long");
    await audit(actor.service, actor.profile, "announcement.update_requested", undefined, { length: content.length });
    const { error } = await actor.service.from("announcements").upsert({
      id: 1,
      content,
      updated_by: actor.profile.id,
      updated_at: new Date().toISOString(),
    });
    if (error) throw error;
    await audit(actor.service, actor.profile, "announcement.updated", undefined, { length: content.length });
    return json({ ok: true, content });
  }

  if (action === "create_test_account") {
    const role = typeof body.role === "string" ? body.role : "";
    if (!MANAGEABLE_ROLES.includes(role)) throw new ApiError(400, "invalid_test_role");
    const displayName = typeof body.displayName === "string" ? body.displayName.trim() : "";
    if ([...displayName].length < 2 || [...displayName].length > 32) {
      throw new ApiError(400, "invalid_display_name");
    }

    const accountCode = `test-${randomToken(8)}`;
    const password = randomToken(32);
    const email = `koder-${crypto.randomUUID()}@accounts.invalid`;
    const expiresAt = new Date(Date.now() + TEST_ACCOUNT_TTL_MS).toISOString();
    const { data: created, error: createError } = await actor.service.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      user_metadata: { account_code: accountCode, display_name: displayName },
    });
    if (createError || !created.user) throw new ApiError(500, "test_account_creation_failed");

    const { data: profile, error: profileError } = await actor.service.rpc("promote_test_account", {
      p_user_id: created.user.id,
      p_role: role,
      p_expires_at: expiresAt,
      p_actor_id: actor.profile.id,
      p_actor_role: actor.profile.role,
    });
    if (profileError || !profile) {
      const { error: cleanupError } = await actor.service.auth.admin.deleteUser(created.user.id);
      if (cleanupError) {
        const { error: disableError } = await actor.service.from("profiles")
          .update({ disabled_at: new Date().toISOString(), expires_at: new Date().toISOString() })
          .eq("id", created.user.id);
        console.error("KODER test-account cleanup failed.");
        if (disableError) throw new ApiError(500, "test_account_cleanup_failed");
      }
      throw new ApiError(500, "test_account_creation_failed");
    }
    return json({ ok: true, account: profile, oneTimePassword: password }, 201);
  }

  const targetId = typeof body.targetId === "string" ? body.targetId : "";
  const target = await findManageableTarget(actor.service, targetId);
  const confirmation = typeof body.confirmAccountCode === "string"
    ? normalizeAccountCode(body.confirmAccountCode)
    : "";
  if (confirmation !== target.account_code_normalized) throw new ApiError(400, "confirmation_mismatch");

  if (action === "reset_password") {
    const password = typeof body.password === "string" ? body.password : "";
    if (password.length < 8 || password.length > 256) throw new ApiError(400, "invalid_password");
    await audit(actor.service, actor.profile, "account.password_reset_requested", target);
    const { error } = await actor.service.auth.admin.updateUserById(target.id, { password });
    if (error) throw error;
    const { error: revokeError } = await actor.service.rpc("revoke_user_sessions", { p_user_id: target.id });
    if (revokeError) throw revokeError;
    await audit(actor.service, actor.profile, "account.password_reset_completed", target);
    return json({ ok: true });
  }

  if (action === "delete_account") {
    if (target.id === actor.profile.id) throw new ApiError(400, "cannot_delete_self");
    await audit(actor.service, actor.profile, "account.delete_requested", target);
    const { error } = await actor.service.auth.admin.deleteUser(target.id);
    if (error) throw error;
    await audit(actor.service, actor.profile, "account.deleted", target);
    return json({ ok: true });
  }

  throw new ApiError(400, "unsupported_action");
}));
