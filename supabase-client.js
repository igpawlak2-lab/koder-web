import { hasSupabaseConfig, SUPABASE_ANON_KEY, SUPABASE_URL } from "./supabase-config.js";

export async function createKoderSupabaseClient() {
  if (!hasSupabaseConfig()) return null;
  const { createClient } = await import("https://esm.sh/@supabase/supabase-js@2.49.1");
  return createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    auth: {
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: false,
      storage: window.sessionStorage,
      storageKey: "koder-supabase-session",
    },
  });
}
