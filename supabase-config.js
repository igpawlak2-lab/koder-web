// Public browser configuration only. Never put a Supabase service-role key here.
export const SUPABASE_URL = "https://addpzzoasrzcdymlzicp.supabase.co";
export const SUPABASE_ANON_KEY = "sb_publishable_ZXAxzMjaXfxHfBnBFX9bkQ_QQjfkVp8";
export const KODER_SITE_URL = "https://igpawlak2-lab.github.io/koder-web";
export const KODER_ALLOWED_ORIGIN = new URL(KODER_SITE_URL).origin;

export function hasSupabaseConfig() {
  return /^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(SUPABASE_URL) &&
    !SUPABASE_URL.includes("YOUR_PROJECT_REF") &&
    SUPABASE_ANON_KEY.length > 20 &&
    !SUPABASE_ANON_KEY.includes("YOUR_PUBLIC_");
}
