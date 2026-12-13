#!/usr/bin/env python3
"""Provision a reserved KODER account through Supabase Auth's Admin API."""

from __future__ import annotations

import base64
import getpass
import json
import re
import secrets
import sys
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings

RESERVED_ROLES = {
    "admin2": frozenset({"admin2", "owner"}),
    "kody": frozenset({"kody", "owner"}),
}
PROJECT_HOST = re.compile(r"^[a-z0-9-]+\.supabase\.co$", re.IGNORECASE)
USER_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.IGNORECASE)


class ProvisioningError(Exception):
    """A safe-to-display provisioning failure."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def canonical_reserved_code(value: str) -> str:
    normalized = unicodedata.normalize("NFC", value.strip()).casefold()
    if normalized not in RESERVED_ROLES:
        raise ProvisioningError("Choose only the reserved account code admin2 or kody.")
    return normalized


def validate_role(account_code: str, role: str) -> str:
    role = role.strip().lower()
    if role not in RESERVED_ROLES[account_code]:
        raise ProvisioningError("The selected role is not allowed for this reserved account.")
    return role


def validate_display_name(value: str) -> str:
    name = value.strip()
    if not 2 <= len(name) <= 32 or any(ord(char) < 32 for char in name):
        raise ProvisioningError("Display name must be 2-32 characters without control characters.")
    return name


def validate_project_url(value: str) -> tuple[str, str]:
    parsed = urllib.parse.urlsplit(value.strip().rstrip("/"))
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or not PROJECT_HOST.fullmatch(parsed.hostname)
        or parsed.netloc.lower() != parsed.hostname.lower()
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
    ):
        raise ProvisioningError("Enter a Supabase project URL such as https://<project-ref>.supabase.co.")
    return f"https://{parsed.hostname}", parsed.hostname.split(".", 1)[0]


def is_service_role_key(value: str) -> bool:
    if value.startswith("sb_secret_"):
        return True
    if value.startswith("sb_publishable_"):
        return False
    parts = value.split(".")
    if len(parts) != 3:
        return False
    try:
        payload = parts[1]
        payload += "=" * (-len(payload) % 4)
        decoded = base64.urlsafe_b64decode(payload.encode("ascii"))
        return json.loads(decoded).get("role") == "service_role"
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return False


def build_user_payload(account_code: str, display_name: str, role: str, password: str) -> dict:
    account_code = canonical_reserved_code(account_code)
    display_name = validate_display_name(display_name)
    role = validate_role(account_code, role)
    if len(password) < 12 or len(password) > 256:
        raise ProvisioningError("Use a password between 12 and 256 characters.")
    return {
        "email": f"koder-{uuid.uuid4()}@accounts.invalid",
        "password": password,
        "email_confirm": True,
        "user_metadata": {
            "account_code": account_code,
            "display_name": display_name,
            "provisioning_role": role,
        },
        "app_metadata": {"koder_provisioned": True},
    }


def api_request(
    project_url: str,
    service_key: str,
    path: str,
    method: str = "GET",
    payload: dict | None = None,
):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        f"{project_url}{path}",
        data=data,
        method=method,
        headers={
            "apikey": service_key,
            "Authorization": f"Bearer {service_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        opener = urllib.request.build_opener(NoRedirectHandler)
        with opener.open(request, timeout=20) as response:
            raw = response.read(1_000_000)
    except urllib.error.HTTPError as error:
        error.close()
        raise ProvisioningError(
            f"Supabase request failed with HTTP {error.code}; verify setup and local key."
        ) from None
    except (urllib.error.URLError, TimeoutError):
        raise ProvisioningError("Could not reach the Supabase project.") from None

    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise ProvisioningError("Supabase returned an unexpected response.") from None


def rest_get(project_url: str, service_key: str, params: dict[str, str]):
    query = urllib.parse.urlencode(params)
    return api_request(project_url, service_key, f"/rest/v1/profiles?{query}")


def verify_project_ready(project_url: str, service_key: str) -> None:
    settings = api_request(project_url, service_key, "/auth/v1/settings")
    if not isinstance(settings, dict) or settings.get("disable_signup") is not True:
        raise ProvisioningError("Disable public signups in Supabase Auth before provisioning.")
    profiles = rest_get(project_url, service_key, {"select": "id", "limit": "0"})
    if not isinstance(profiles, list):
        raise ProvisioningError("The KODER profiles table is unavailable; apply migrations first.")


def read_hidden(prompt: str) -> str:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass(prompt)
    except getpass.GetPassWarning:
        raise ProvisioningError("Could not read a secret without echo; use a local interactive terminal.") from None


def prompt_password() -> str:
    password = read_hidden("New account password (not displayed): ")
    confirmation = read_hidden("Repeat password: ")
    if not secrets.compare_digest(password, confirmation):
        raise ProvisioningError("Passwords did not match.")
    if len(password) < 12 or len(password) > 256:
        raise ProvisioningError("Use a password between 12 and 256 characters.")
    return password


def provision() -> None:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ProvisioningError("Run this utility interactively in a local terminal.")
    if len(sys.argv) != 1:
        raise ProvisioningError("This utility accepts no command-line arguments.")

    print("Reserved-account setup uses the Supabase Admin API.")
    project_url, project_ref = validate_project_url(input("Supabase project URL: "))
    if input(f"Type project ref '{project_ref}' to confirm the target: ").strip() != project_ref:
        raise ProvisioningError("Project confirmation did not match.")

    service_key = read_hidden("Supabase service-role key (not displayed): ").strip()
    if not service_key or not is_service_role_key(service_key):
        raise ProvisioningError("A service-role or Supabase secret key is required; publishable keys are rejected.")
    verify_project_ready(project_url, service_key)

    account_code = canonical_reserved_code(input("Reserved account code (admin2 or kody): "))
    existing = rest_get(
        project_url,
        service_key,
        {
            "select": "id",
            "account_code_normalized": f"eq.{account_code}",
            "limit": "1",
        },
    )
    if not isinstance(existing, list):
        raise ProvisioningError("Could not verify whether this reserved account already exists.")
    if existing:
        raise ProvisioningError("This reserved account already has a KODER profile.")

    role = validate_role(account_code, input(f"Role ({'/'.join(sorted(RESERVED_ROLES[account_code]))}) [{account_code}]: ") or account_code)
    if role == "owner" and input("Type 'GRANT OWNER' to confirm full owner privileges: ").strip() != "GRANT OWNER":
        raise ProvisioningError("Owner role confirmation did not match.")
    display_name = validate_display_name(input("Display name: "))
    password = prompt_password()

    print(f"Target project: {project_ref}; account: {account_code}; role: {role}")
    if input(f"Type '{account_code}' to create this account: ").strip() != account_code:
        raise ProvisioningError("Account confirmation did not match.")

    payload = build_user_payload(account_code, display_name, role, password)
    created = api_request(
        project_url,
        service_key,
        "/auth/v1/admin/users",
        method="POST",
        payload=payload,
    )
    user_id = created.get("id") if isinstance(created, dict) else None
    if not isinstance(user_id, str) or not USER_ID.fullmatch(user_id):
        raise ProvisioningError(
            "Supabase returned no valid user ID; inspect Auth users before retrying."
        )

    try:
        profile_rows = rest_get(
            project_url,
            service_key,
            {
                "select": "id,account_code,display_name,role",
                "id": f"eq.{user_id}",
                "limit": "1",
            },
        )
    except ProvisioningError:
        try:
            api_request(project_url, service_key, f"/auth/v1/admin/users/{user_id}", method="DELETE")
        except ProvisioningError:
            raise ProvisioningError(
                "Profile verification failed and automatic cleanup failed; contact the project administrator."
            ) from None
        raise ProvisioningError("Profile verification failed; the newly created Auth account was removed.") from None

    if (
        not isinstance(profile_rows, list)
        or len(profile_rows) != 1
        or not isinstance(profile_rows[0], dict)
        or profile_rows[0].get("id") != user_id
        or profile_rows[0].get("account_code") != account_code
        or profile_rows[0].get("display_name") != display_name
        or profile_rows[0].get("role") != role
    ):
        try:
            api_request(project_url, service_key, f"/auth/v1/admin/users/{user_id}", method="DELETE")
        except ProvisioningError:
            raise ProvisioningError(
                "The profile check failed and automatic cleanup failed; contact the project administrator."
            ) from None
        raise ProvisioningError("The created account did not receive the expected KODER profile; it was removed.")

    print(f"Created reserved account '{account_code}' with role '{role}' in project '{project_ref}'.")
    print("The initial password was not displayed or saved. Enroll this account in TOTP MFA before use.")


def main() -> int:
    try:
        provision()
        return 0
    except (ProvisioningError, EOFError, KeyboardInterrupt) as error:
        message = str(error) or "Operation cancelled."
        print(f"Provisioning stopped: {message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
