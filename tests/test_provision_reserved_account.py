import base64
import getpass
import json
import unittest
import urllib.error
from unittest.mock import patch

from scripts.provision_reserved_account import (
    ProvisioningError,
    api_request,
    build_user_payload,
    canonical_reserved_code,
    is_service_role_key,
    read_hidden,
    validate_display_name,
    validate_project_url,
    validate_role,
)


def jwt_with_role(role):
    payload = base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=")
    return f"header.{payload}.signature"


class ProvisioningValidationTests(unittest.TestCase):
    def test_reserved_codes_are_canonicalized_and_only_reserved_values_allowed(self):
        self.assertEqual(canonical_reserved_code(" ADMIN2 "), "admin2")
        self.assertEqual(canonical_reserved_code("KODY"), "kody")
        with self.assertRaises(ProvisioningError):
            canonical_reserved_code("ordinary-user")

    def test_role_must_match_reserved_account(self):
        self.assertEqual(validate_role("admin2", "admin2"), "admin2")
        self.assertEqual(validate_role("admin2", "owner"), "owner")
        self.assertEqual(validate_role("kody", "kody"), "kody")
        with self.assertRaises(ProvisioningError):
            validate_role("admin2", "kody")

    def test_project_url_requires_supabase_https_host_without_path(self):
        self.assertEqual(
            validate_project_url("https://project-ref.supabase.co/"),
            ("https://project-ref.supabase.co", "project-ref"),
        )
        for value in (
            "http://project-ref.supabase.co",
            "https://example.com",
            "https://project-ref.supabase.co/path",
        ):
            with self.subTest(value=value), self.assertRaises(ProvisioningError):
                validate_project_url(value)

    def test_only_service_role_or_secret_keys_are_accepted(self):
        self.assertTrue(is_service_role_key(jwt_with_role("service_role")))
        self.assertFalse(is_service_role_key("sb_publishable_public-value"))
        self.assertFalse(is_service_role_key(jwt_with_role("anon")))

    def test_create_payload_uses_trusted_metadata_and_internal_email(self):
        password = "p" * 24
        payload = build_user_payload("admin2", "Admin Two", "admin2", password)
        self.assertEqual(payload["user_metadata"], {
            "account_code": "admin2",
            "display_name": "Admin Two",
            "provisioning_role": "admin2",
        })
        self.assertEqual(payload["app_metadata"], {"koder_provisioned": True})
        self.assertRegex(payload["email"], r"^koder-[0-9a-f-]+@accounts\.invalid$")
        self.assertEqual(payload["password"], password)

    def test_display_name_validation(self):
        self.assertEqual(validate_display_name("  Łukasz  "), "Łukasz")
        for value in ("A", "A\nB", "x" * 33):
            with self.subTest(value=value), self.assertRaises(ProvisioningError):
                validate_display_name(value)

    @patch("scripts.provision_reserved_account.urllib.request.build_opener")
    def test_api_errors_do_not_echo_the_service_key(self, build_opener):
        key = "test-key-not-a-credential"
        opener = build_opener.return_value
        opener.open.side_effect = urllib.error.HTTPError(
            "https://project-ref.supabase.co/auth/v1/settings",
            401,
            "unauthorized",
            {},
            None,
        )
        with self.assertRaises(ProvisioningError) as raised:
            api_request("https://project-ref.supabase.co", key, "/auth/v1/settings")
        self.assertIn("401", str(raised.exception))
        self.assertNotIn(key, str(raised.exception))
        build_opener.assert_called_once()

    @patch("scripts.provision_reserved_account.getpass.getpass")
    def test_secret_prompt_fails_if_terminal_would_echo(self, getpass_call):
        getpass_call.side_effect = getpass.GetPassWarning("terminal cannot disable echo")
        with self.assertRaises(ProvisioningError) as raised:
            read_hidden("secret: ")
        self.assertNotIn("terminal cannot disable echo", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
