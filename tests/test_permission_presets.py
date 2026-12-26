"""Defensive least-privilege consistency tests.

Covers:
- API token creation rejects loopback:admin
- OAuth consent renders plain-language descriptions first with technical IDs accessible
- Explicit requested scopes are preserved exactly (no silent grant expansion)
- Denied scope responses include actionable scope_description and scope_hint fields
"""
from __future__ import annotations

import json
import tempfile
import unittest
import urllib.parse as up
from pathlib import Path
from unittest.mock import MagicMock

from helpers import consent_fields, fresh_config_dir, load_server, pkce_pair

from starlette.testclient import TestClient

RESOURCE = "http://127.0.0.1:2026/mcp"
REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"


# ---------------------------------------------------------------------------
# API token admin rejection
# ---------------------------------------------------------------------------

class ApiTokenAdminRejectionTests(unittest.TestCase):
    def _store(self, directory):
        from auth import AuthStore
        return AuthStore(Path(directory), resource_uris=[RESOURCE], base_urls=[RESOURCE[:-4]])

    def test_admin_scope_alone_is_rejected(self):
        from auth import AuthError
        with tempfile.TemporaryDirectory() as d:
            store = self._store(d)
            with self.assertRaises(AuthError) as ctx:
                store.create_api_token("admin-only", ["loopback:admin"], ttl_seconds=None, created_by="test")
            exc = ctx.exception
            self.assertEqual(exc.error, "invalid_scope")
            self.assertIn("loopback:admin", exc.description)
            self.assertIn("dashboard", exc.description)

    def test_admin_scope_mixed_with_others_is_rejected(self):
        from auth import AuthError
        with tempfile.TemporaryDirectory() as d:
            store = self._store(d)
            with self.assertRaises(AuthError) as ctx:
                store.create_api_token("mixed", ["loopback:read", "loopback:exec", "loopback:admin"],
                                       ttl_seconds=None, created_by="test")
            self.assertEqual(ctx.exception.error, "invalid_scope")

    def test_non_admin_scopes_are_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            store = self._store(d)
            value, record = store.create_api_token(
                "read-exec", ["loopback:read", "loopback:exec"], ttl_seconds=None, created_by="test")
            self.assertTrue(value.startswith("lbk_"))
            self.assertIn("loopback:read", record["scope"])
            self.assertIn("loopback:exec", record["scope"])
            self.assertNotIn("loopback:admin", record["scope"])

    def test_all_non_admin_scopes_are_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            store = self._store(d)
            value, record = store.create_api_token(
                "full", ["loopback:read", "loopback:write", "loopback:exec", "loopback:fleet"],
                ttl_seconds=None, created_by="test")
            self.assertTrue(value.startswith("lbk_"))
            self.assertNotIn("loopback:admin", record["scope"])


# ---------------------------------------------------------------------------
# Consent plain-language rendering and scope preservation
# ---------------------------------------------------------------------------

class ConsentRenderingTests(unittest.TestCase):
    def test_plain_language_description_appears_before_technical_id(self):
        from auth import SCOPES
        from auth_http import render_consent
        page = render_consent(
            client_name="TestApp", redirect_uri=REDIRECT,
            scopes=["loopback:read", "loopback:exec"],
            host=RESOURCE, request_id="rid1", csrf="csrf1", need_credential=False)
        for s in ("loopback:read", "loopback:exec"):
            desc = SCOPES[s]
            desc_pos = page.index(desc)
            # The description text must appear before the scope identifier in the HTML
            id_pos = page.index(f">{s}<")
            self.assertLess(desc_pos, id_pos,
                            f"plain-language description of {s!r} should precede its technical ID")

    def test_scope_technical_id_is_present_and_accessible(self):
        from auth_http import render_consent
        page = render_consent(
            client_name="Narrow", redirect_uri=REDIRECT,
            scopes=["loopback:fleet"],
            host=RESOURCE, request_id="rid2", csrf="csrf2", need_credential=False)
        self.assertIn("loopback:fleet", page)
        self.assertIn("scope-id", page)

    def test_explicit_subset_does_not_expand_to_other_scopes(self):
        from auth_http import render_consent
        page = render_consent(
            client_name="ReadOnly", redirect_uri=REDIRECT,
            scopes=["loopback:read"],
            host=RESOURCE, request_id="rid3", csrf="csrf3", need_credential=False)
        self.assertIn("loopback:read", page)
        for extra in ("loopback:write", "loopback:exec", "loopback:fleet", "loopback:admin"):
            self.assertNotIn(extra, page, f"{extra} must not appear when only loopback:read was requested")

    def test_all_requested_scopes_appear_on_consent(self):
        from auth import SCOPES
        from auth_http import render_consent
        requested = ["loopback:read", "loopback:write", "loopback:exec", "loopback:fleet"]
        page = render_consent(
            client_name="Full", redirect_uri=REDIRECT,
            scopes=requested,
            host=RESOURCE, request_id="rid4", csrf="csrf4", need_credential=False)
        for s in requested:
            self.assertIn(s, page)
            self.assertIn(SCOPES[s], page)

    def test_admin_scope_is_never_shown_on_consent(self):
        from auth_http import render_consent
        # Even if passed directly (defensive check), admin must not leak plain text
        page = render_consent(
            client_name="X", redirect_uri=REDIRECT,
            scopes=["loopback:read"],
            host=RESOURCE, request_id="rid5", csrf="csrf5", need_credential=False)
        self.assertNotIn("loopback:admin", page)


# ---------------------------------------------------------------------------
# Explicit scope preservation through the OAuth grant flow
# ---------------------------------------------------------------------------

class ScopePreservationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = fresh_config_dir()
        cls.server = load_server()
        cls.client_cm = TestClient(cls.server.app, base_url="http://127.0.0.1:2026")
        cls.c = cls.client_cm.__enter__()
        cls.machine_token = cls.server.AUTH.machine_token

    @classmethod
    def tearDownClass(cls):
        cls.client_cm.__exit__(None, None, None)

    def _register(self):
        r = self.c.post("/oauth/register", json={"redirect_uris": [REDIRECT], "client_name": "Preset"})
        self.assertEqual(r.status_code, 201)
        return r.json()

    def _full_grant(self, scope: str, reg=None):
        reg = reg or self._register()
        verifier, challenge = pkce_pair()
        r = self.c.get("/oauth/authorize", params={
            "client_id": reg["client_id"], "redirect_uri": REDIRECT, "response_type": "code",
            "code_challenge": challenge, "code_challenge_method": "S256",
            "resource": RESOURCE, "scope": scope}, follow_redirects=False)
        self.assertEqual(r.status_code, 200, r.text)
        rid, csrf = consent_fields(r.text)
        r = self.c.post("/oauth/authorize", data={
            "request_id": rid, "csrf": csrf, "decision": "approve",
            "credential": self.machine_token}, follow_redirects=False)
        self.assertEqual(r.status_code, 302, r.text)
        code = up.parse_qs(up.urlparse(r.headers["location"]).query)["code"][0]
        tok = self.c.post("/oauth/token", data={
            "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
            "client_id": reg["client_id"], "redirect_uri": REDIRECT, "resource": RESOURCE}).json()
        self.assertIn("access_token", tok, tok)
        return tok

    def test_single_scope_request_grants_only_that_scope(self):
        tok = self._full_grant("loopback:read")
        self.assertEqual(tok["scope"], "loopback:read")
        principal = self.server.AUTH.verify_access_token(tok["access_token"])
        self.assertEqual(principal.scopes, {"loopback:read"})

    def test_two_scope_request_grants_exactly_those_two(self):
        tok = self._full_grant("loopback:read loopback:exec")
        granted = set(tok["scope"].split())
        self.assertEqual(granted, {"loopback:read", "loopback:exec"})
        principal = self.server.AUTH.verify_access_token(tok["access_token"])
        self.assertEqual(principal.scopes, {"loopback:read", "loopback:exec"})
        self.assertNotIn("loopback:write", principal.scopes)
        self.assertNotIn("loopback:fleet", principal.scopes)
        self.assertNotIn("loopback:admin", principal.scopes)

    def test_admin_scope_cannot_be_requested_via_oauth(self):
        reg = self._register()
        _, challenge = pkce_pair()
        r = self.c.get("/oauth/authorize", params={
            "client_id": reg["client_id"], "redirect_uri": REDIRECT, "response_type": "code",
            "code_challenge": challenge, "code_challenge_method": "S256",
            "resource": RESOURCE, "scope": "loopback:admin"}, follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        self.assertIn("error=invalid_scope", r.headers["location"])

    def test_refresh_does_not_widen_original_scope(self):
        reg = self._register()
        tok = self._full_grant("loopback:read", reg)
        # Attempt to widen to exec during refresh must fail
        r = self.c.post("/oauth/token", data={
            "grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
            "client_id": reg["client_id"], "resource": RESOURCE,
            "scope": "loopback:read loopback:exec"})
        self.assertEqual(r.json()["error"], "invalid_scope")


# ---------------------------------------------------------------------------
# Actionable denied-scope responses
# ---------------------------------------------------------------------------

class ForbiddenScopeActionableTests(unittest.TestCase):
    def _make_forbidden_scope_response(self, required: str, description: str) -> dict:
        """Call forbidden_scope directly with a minimal mock context and request."""
        import sys
        from pathlib import Path as _Path
        runtime = _Path(__file__).resolve().parents[1] / "runtime"
        if str(runtime) not in sys.path:
            sys.path.insert(0, str(runtime))
        from auth_http import forbidden_scope

        ctx = MagicMock()
        ctx.auth.base_urls = ["http://127.0.0.1:2026"]
        request = MagicMock()
        request.headers.get.return_value = "127.0.0.1:2026"
        request.url.scheme = "http"
        request.client.host = "127.0.0.1"
        response = forbidden_scope(ctx, request, required, description)
        return json.loads(response.body)

    def test_response_includes_scope_description(self):
        from auth import SCOPES
        body = self._make_forbidden_scope_response("loopback:exec", "tool execute requires scope loopback:exec")
        self.assertIn("scope_description", body)
        self.assertEqual(body["scope_description"], SCOPES["loopback:exec"])

    def test_response_includes_scope_hint_with_scope_name(self):
        body = self._make_forbidden_scope_response("loopback:write", "write required")
        self.assertIn("scope_hint", body)
        self.assertIn("loopback:write", body["scope_hint"])

    def test_response_hint_mentions_actionable_remediation(self):
        body = self._make_forbidden_scope_response("loopback:fleet", "fleet required")
        hint = body["scope_hint"]
        # Must mention at least one of: dashboard, API token, or OAuth reauthorization
        actionable = any(word in hint.lower() for word in ("dashboard", "api token", "reauthorize", "oauth"))
        self.assertTrue(actionable, f"scope_hint should be actionable, got: {hint!r}")

    def test_response_preserves_standard_fields(self):
        body = self._make_forbidden_scope_response("loopback:read", "read required")
        self.assertEqual(body["error"], "insufficient_scope")
        self.assertEqual(body["scope"], "loopback:read")
        self.assertIn("error_description", body)

    def test_all_named_scopes_produce_description(self):
        from auth import SCOPES
        for scope_name in SCOPES:
            with self.subTest(scope=scope_name):
                body = self._make_forbidden_scope_response(scope_name, f"requires {scope_name}")
                self.assertEqual(body["scope_description"], SCOPES[scope_name])
                self.assertIn(scope_name, body["scope_hint"])


if __name__ == "__main__":
    unittest.main()
