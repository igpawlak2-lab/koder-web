# KODER

KODER encodes and decodes Polish text with three periodic-table protocols. The
page can be opened as a guest without a backend. The browser Supabase URL and
publishable key are configured for the `addpzzoasrzcdymlzicp` project, but the
required database schema and Edge Functions have not been deployed; account
features are not ready for live use.

## Local preview

Serve the repository root over HTTP rather than opening `index.html` directly:

```sh
python3 -m http.server 8000
```

Then open `http://localhost:8000`. The app imports browser modules and loads
Tailwind, Lucide, Inter, and Supabase JS from their public CDNs.

## Supabase setup

This repository contains a Supabase integration scaffold configured with the
project URL and public publishable key. Read-only Auth settings confirmed that
the public key is accepted by the project. A read-only probe found that
`public.profiles` is not present in the project's schema cache, and the
`app-data` Edge Function is not deployed. The project's current Auth settings
also report public signup enabled; disable it before enabling KODER accounts.
No KODER authentication flow has been deployed or verified.

1. Install the Supabase CLI and Deno. Validate against a separate, non-production
   Supabase project first. From the repository root, authenticate and link it:

   ```sh
   supabase login
   supabase link --project-ref <TEST_PROJECT_REF>
   deno test supabase/functions/_shared/account-code.test.ts
   deno check supabase/functions/_shared/http.ts \
     supabase/functions/account-admin/index.ts \
     supabase/functions/account-login/index.ts \
     supabase/functions/account-recovery/index.ts \
     supabase/functions/account-signup/index.ts \
     supabase/functions/app-data/index.ts \
     supabase/functions/profile-migration/index.ts \
     supabase/functions/recovery-admin/index.ts
   ```

2. In the linked test project's Dashboard:

   - Under **Authentication → URL Configuration**, set the Site URL to
     `https://igpawlak2-lab.github.io/koder-web`.
   - Under **Authentication → Settings**, disable public signups. The currently
     configured project reports signups enabled.
   - Enable TOTP MFA and enroll the reserved operators before granting them
     access to privileged panels.

3. Apply the migrations from the repository root. The CLI may prompt for the
   database password; enter it only in the local terminal:

   ```sh
   supabase db push
   ```

   The migrations are applied in `supabase/migrations/` order. Do not apply
   them to production until they have been reviewed and tested on the test
   project.

4. Configure Edge Function secrets and deploy the functions:

   ```sh
   supabase secrets set \
     ALLOWED_ORIGINS=https://igpawlak2-lab.github.io \
     RATE_LIMIT_PEPPER="$(openssl rand -hex 32)"
   supabase functions deploy account-signup
   supabase functions deploy account-login
   supabase functions deploy account-recovery
   supabase functions deploy account-admin
   supabase functions deploy recovery-admin
   supabase functions deploy profile-migration
   supabase functions deploy app-data
   ```

   `ALLOWED_ORIGINS` is a server-side allowlist, not a credential. The browser
   `Origin` header excludes the path in the site URL. Supabase supplies
   `SUPABASE_URL`, `SUPABASE_ANON_KEY`, and `SUPABASE_SERVICE_ROLE_KEY` to Edge
   Functions; never expose or commit the service-role key. The rate-limit
   pepper is secret and should be generated separately for each project.

5. Provision `admin2` and `kody` only through a trusted provider-side Admin API
   script. No bootstrap script is included in this repository. For each Auth
   user, use a unique internal email matching `koder-…@accounts.invalid`,
   securely supplied credentials, user metadata `account_code`,
   `display_name`, and `provisioning_role`, plus trusted app metadata
   `koder_provisioned: true`. The database trigger grants the reserved role
   only when both the trusted marker and matching account code are present.
   Never bootstrap these accounts through public signup, SQL edits, or
   browser-side role flags.

6. Exercise signup, login, reserved-code rejection, profile migration,
   recovery, privileged account actions, and MFA with non-production test
   users. After the test project passes, link the production project using
   `supabase link --project-ref addpzzoasrzcdymlzicp` and repeat the reviewed
   migration, secret, and function-deployment steps.

7. Publish the frontend only after backend checks pass. Commit and push the
   changes to the branch configured as the repository's GitHub Pages source;
   this repository has no `.github/workflows` files, so confirm the Pages
   source branch in repository settings rather than assuming it is `main`.

The public registration function rejects `admin2` and `kody` server-side.
Profiles, roles, history, notepad, community, support, and staff data are
server-backed. `admin2` account operations require MFA, exact account-code
confirmation, and audit events; they apply only to regular/test accounts.
`kody` can read account metadata and manage one-time recovery codes, but cannot
manage an `owner` account's recovery codes. Recovery tokens are random,
one-time, expire after one year, and are stored only as salted hashes. Their
plaintext is returned only when first issued. Test accounts stop authenticating
after 20 minutes; this version does not automatically purge expired rows.

The startup migration can copy only display name and visual profile settings
from an existing local account after the matching Supabase account signs in.
It never imports a local password, role, or security code. Legacy local user
records are removed from the KODER localStorage entry when the page starts;
personal history and notepad are not migrated.

Until the migrations, Edge Functions, server secrets, Auth settings, and
reserved accounts are configured and tested, KODER should be used only as a
guest encoder. The public browser key was accepted by Auth settings, but
read-only checks confirmed the KODER schema and Edge Functions are absent. No
production deployment or live authentication check has been performed.
