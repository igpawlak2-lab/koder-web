import { createKoderSupabaseClient } from "./supabase-client.js";
import { hasSupabaseConfig, SUPABASE_ANON_KEY, SUPABASE_URL } from "./supabase-config.js";

let client = null;
let clientPromise = null;
let profile = null;

export async function initializeSupabaseApp(onProfileChange) {
  if (!hasSupabaseConfig()) return null;
  client = await ensureClient();
  const { data: { subscription } } = client.auth.onAuthStateChange((_event, session) => {
    queueMicrotask(() => {
      void refreshProfile(onProfileChange, session).catch((error) => {
        profile = null;
        onProfileChange?.(null);
        window.dispatchEvent(new CustomEvent("koder-auth-error", { detail: error }));
      });
    });
  });
  await refreshProfile(onProfileChange);
  return () => subscription.unsubscribe();
}

export function isSupabaseConfigured() {
  return hasSupabaseConfig();
}

export function getKoderClient() {
  return client;
}

export function getKoderProfile() {
  return profile;
}

async function ensureClient() {
  if (!clientPromise) clientPromise = createKoderSupabaseClient();
  client = await clientPromise;
  if (!client) throw new Error("supabase_not_configured");
  return client;
}

export async function loadPublicKoderData() {
  if (!client) return { comments: [], likeCount: 0, announcement: "" };
  const [comments, likes, announcement] = await Promise.all([
    client.from("community_comments")
      .select("id,user_id,author_name,body,created_at")
      .is("deleted_at", null)
      .order("created_at", { ascending: false })
      .limit(100),
    client.rpc("community_like_count"),
    client.from("announcements").select("content").eq("id", 1).maybeSingle(),
  ]);
  if (comments.error) throw comments.error;
  if (likes.error) throw likes.error;
  if (announcement.error) throw announcement.error;
  return {
    comments: comments.data || [],
    likeCount: Number(likes.data || 0),
    announcement: announcement.data?.content || "",
  };
}

async function refreshProfile(onProfileChange, providedSession = null) {
  if (!client) return null;
  const sessionResult = providedSession
    ? { data: { session: providedSession } }
    : await client.auth.getSession();
  const session = sessionResult.data.session;
  if (!session) {
    profile = null;
    onProfileChange?.(profile);
    return null;
  }
  const { data, error } = await client.from("profiles")
    .select("id,account_code,account_code_normalized,display_name,role,visual_preset,theme_color,background_color,button_color,is_test_account,expires_at,disabled_at,created_at")
    .eq("id", session.user.id)
    .maybeSingle();
  if (error) throw error;
  if (!data || data.disabled_at || (data.expires_at && Date.parse(data.expires_at) <= Date.now())) {
    await client.auth.signOut();
    profile = null;
    onProfileChange?.(profile);
    return null;
  }
  profile = data;
  onProfileChange?.(profile);
  return profile;
}

async function invoke(name, body, { auth = true } = {}) {
  await ensureClient();
  const { data: { session } } = await client.auth.getSession();
  if (auth && !session) throw new Error("authentication_required");
  const headers = {
    "Content-Type": "application/json",
    apikey: SUPABASE_ANON_KEY,
  };
  if (session?.access_token) headers.Authorization = `Bearer ${session.access_token}`;
  const response = await fetch(`${SUPABASE_URL}/functions/v1/${name}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error("invalid_server_response");
  }
  if (!response.ok) {
    const error = new Error(typeof result.error === "string" ? result.error : "request_failed");
    error.status = response.status;
    throw error;
  }
  return result;
}

export async function callKoderFunction(name, body) {
  return invoke(name, body);
}

async function stepUpForMfa() {
  await ensureClient();
  const assurance = await client.auth.mfa.getAuthenticatorAssuranceLevel();
  if (assurance.error) throw assurance.error;
  if (assurance.data.currentLevel === "aal2") return;
  const listed = await client.auth.mfa.listFactors();
  if (listed.error) throw listed.error;
  const factor = listed.data.totp.find((item) => item.status === "verified");
  if (!factor) throw new Error("mfa_setup_required");
  const challenge = await client.auth.mfa.challenge({ factorId: factor.id });
  if (challenge.error) throw challenge.error;
  const code = window.prompt("Wpisz aktualny kod MFA, aby potwierdzić tę operację.");
  if (!code) throw new Error("step_up_cancelled");
  const verified = await client.auth.mfa.verify({
    factorId: factor.id,
    challengeId: challenge.data.id,
    code: code.trim(),
  });
  if (verified.error) throw verified.error;
}

export async function callPrivilegedKoderFunction(name, body) {
  try {
    return await invoke(name, body);
  } catch (error) {
    if (error.message !== "step_up_required") throw error;
    await stepUpForMfa();
    return invoke(name, body);
  }
}

export async function signUpWithAccountCode(accountCode, displayName, password) {
  return invoke("account-signup", { accountCode, displayName, password }, { auth: false });
}

export async function signInWithAccountCode(accountCode, password) {
  await ensureClient();
  const result = await invoke("account-login", { accountCode, password }, { auth: false });
  const { error } = await client.auth.setSession({
    access_token: result.access_token,
    refresh_token: result.refresh_token,
  });
  if (error) throw error;
  return refreshProfile();
}

export async function recoverAccount(accountCode, recoveryCode, newPassword) {
  return invoke("account-recovery", { accountCode, recoveryCode, newPassword }, { auth: false });
}

export async function updateOwnProfile(values) {
  await ensureClient();
  if (!profile) throw new Error("authentication_required");
  const { data, error } = await client.from("profiles")
    .update(values)
    .eq("id", profile.id)
    .select("id,account_code,account_code_normalized,display_name,role,visual_preset,theme_color,background_color,button_color,is_test_account,expires_at,disabled_at,created_at")
    .single();
  if (error) throw error;
  profile = data;
  return profile;
}

export async function migrateLegacyProfile(legacyAccountCode, legacyProfile) {
  const result = await invoke("profile-migration", {
    action: "migrate_profile",
    legacyAccountCode,
    profile: legacyProfile,
  });
  if (result.migrated) await refreshProfile();
  return result;
}

export async function signOutKoder() {
  if (!client) return;
  const { error } = await client.auth.signOut();
  if (error) throw error;
  profile = null;
}
