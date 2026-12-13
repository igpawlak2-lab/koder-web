import {
  ApiError,
  createRecoveryCode,
  json,
  readJson,
  requireActor,
  serve,
} from "../_shared/http.ts";

const ROLES = ["kody", "owner"] as const;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

Deno.serve((request) => serve(request, async (req) => {
  const actor = await requireActor(req, [...ROLES], true);
  const body = await readJson(req);
  const action = body.action;

  if (action === "list_accounts") {
    const { data, error } = await actor.service
      .from("profiles")
      .select("id,account_code,display_name,role,is_test_account,expires_at,disabled_at,created_at")
      .order("created_at", { ascending: false });
    if (error) throw error;
    return json({ accounts: data || [] });
  }

  if (action === "list_codes" || action === "create_code" || action === "rotate_codes" || action === "revoke_code") {
    const targetId = typeof body.targetId === "string" ? body.targetId : "";
    if (!UUID_PATTERN.test(targetId)) throw new ApiError(400, "invalid_target");
    const { data: target, error: targetError } = await actor.service
      .from("profiles")
      .select("id,account_code,account_code_normalized,display_name,role,visual_preset,theme_color,background_color,button_color,is_test_account,expires_at,disabled_at,created_at")
      .eq("id", targetId)
      .maybeSingle();
    if (targetError) throw targetError;
    if (!target || target.role === "owner") throw new ApiError(404, "account_unavailable");

    if (action === "list_codes") {
      const { data, error } = await actor.service
        .from("recovery_codes")
        .select("id,created_at,expires_at,used_at,revoked_at")
        .eq("user_id", target.id)
        .order("created_at", { ascending: false });
      if (error) throw error;
      return json({ codes: data || [] });
    }

    if (action === "revoke_code") {
      const codeId = typeof body.codeId === "string" ? body.codeId : "";
      if (!UUID_PATTERN.test(codeId)) throw new ApiError(400, "invalid_code_id");
      const { data, error } = await actor.service.rpc("revoke_recovery_code", {
        p_user_id: target.id,
        p_code_id: codeId,
        p_actor_id: actor.profile.id,
        p_actor_role: actor.profile.role,
      });
      if (error) throw error;
      if (data !== true) throw new ApiError(404, "active_code_not_found");
      return json({ ok: true });
    }

    const recovery = await createRecoveryCode(
      actor.service,
      target.id,
      actor.profile.id,
      action === "rotate_codes",
      {
        actorId: actor.profile.id,
        actorRole: actor.profile.role,
        action: action === "rotate_codes" ? "recovery_code.rotated" : "recovery_code.created",
      },
    );
    return json({
      ok: true,
      recoveryCode: recovery.code,
      recoveryCodeId: recovery.id,
      shownOnce: true,
    }, 201);
  }

  throw new ApiError(400, "unsupported_action");
}));
