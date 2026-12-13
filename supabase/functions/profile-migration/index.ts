import { normalizeAccountCode } from "../_shared/account-code.ts";
import {
  ApiError,
  audit,
  json,
  readJson,
  requireActor,
  serve,
} from "../_shared/http.ts";

const PRESETS = ["jasna", "ciemna", "jesienna", "fioletowa"];
const HEX_COLOR = /^#[0-9a-f]{6}$/i;

Deno.serve((request) => serve(request, async (req) => {
  const actor = await requireActor(req, ["user", "vip", "moderator", "owner", "admin2", "kody"]);
  const body = await readJson(req);
  if (body.action !== "migrate_profile") throw new ApiError(400, "unsupported_action");
  if (
    typeof body.legacyAccountCode !== "string" ||
    normalizeAccountCode(body.legacyAccountCode) !== actor.profile.account_code_normalized
  ) {
    throw new ApiError(403, "profile_migration_account_mismatch");
  }
  const { data: current, error: currentError } = await actor.service
    .from("profiles")
    .select("legacy_profile_migrated_at")
    .eq("id", actor.profile.id)
    .single();
  if (currentError) throw currentError;
  if (current.legacy_profile_migrated_at) return json({ migrated: false, alreadyMigrated: true });

  const legacy = body.profile && typeof body.profile === "object" && !Array.isArray(body.profile)
    ? body.profile as Record<string, unknown>
    : {};
  const displayName = typeof legacy.displayName === "string" ? legacy.displayName.trim() : "";
  const preset = typeof legacy.visualPreset === "string" ? legacy.visualPreset : "";
  const themeColor = typeof legacy.themeColor === "string" ? legacy.themeColor : "";
  const backgroundColor = typeof legacy.backgroundColor === "string" ? legacy.backgroundColor : "";
  const buttonColor = typeof legacy.buttonColor === "string" ? legacy.buttonColor : "";
  if (displayName.length < 2 || [...displayName].length > 32 || !PRESETS.includes(preset)) {
    throw new ApiError(400, "invalid_legacy_profile");
  }
  if (![themeColor, backgroundColor, buttonColor].every((color) => HEX_COLOR.test(color))) {
    throw new ApiError(400, "invalid_legacy_profile");
  }

  const { error } = await actor.service.from("profiles").update({
    display_name: displayName,
    visual_preset: preset,
    theme_color: themeColor,
    background_color: backgroundColor,
    button_color: buttonColor,
    legacy_profile_migrated_at: new Date().toISOString(),
  }).eq("id", actor.profile.id);
  if (error) throw error;
  await audit(actor.service, actor.profile, "profile.legacy_migrated", actor.profile, {
    fields: ["display_name", "visual_preset", "theme_color", "background_color", "button_color"],
    password_imported: false,
  });
  return json({ migrated: true });
}));
