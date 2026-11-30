from __future__ import annotations

import http.client
import json
import threading
import unittest
from types import SimpleNamespace

from .fault_http_api import (
    ALLOWED_CORS_HEADERS,
    ALLOWED_WEB_ORIGINS,
    CANONICAL_FORGE_SERVICE_ORIGIN,
    FaultAwareForgeMobileAuthorityHandler,
)
from .http_api import ForgeMobileAuthorityServer

PROTOCOL = "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"


class V3HealthContractTests(unittest.TestCase):
    @staticmethod
    def _runtime(*, configured: bool) -> SimpleNamespace:
        return SimpleNamespace(
            bridge=SimpleNamespace(required_protocol_digest=PROTOCOL),
            uploads=(
                SimpleNamespace(derivation_runtime=object()) if configured else None
            ),
            review_projection=object() if configured else None,
            field_dataset_admission=object() if configured else None,
            fault_episode_submission=object() if configured else None,
        )

    def _request(
        self,
        *,
        method: str = "GET",
        path: str = "/v1/health",
        headers: dict[str, str] | None = None,
        configured: bool = True,
    ) -> tuple[int, dict[str, str], bytes]:
        runtime = self._runtime(configured=configured)
        server = ForgeMobileAuthorityServer(("127.0.0.1", 0), runtime)  # type: ignore[arg-type]
        server.RequestHandlerClass = FaultAwareForgeMobileAuthorityHandler
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection(
            "127.0.0.1",
            server.server_address[1],
            timeout=5,
        )
        try:
            conn.request(method, path, headers=headers or {})
            response = conn.getresponse()
            raw = response.read()
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, response_headers, raw
        finally:
            conn.close()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_health_binds_canonical_origin_protocol_and_security_headers(self) -> None:
        status, headers, raw = self._request()
        body = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["referrer-policy"], "no-referrer")
        self.assertNotIn("access-control-allow-origin", headers)
        self.assertEqual(body["schema"], "musitu.forge.health.v1")
        self.assertEqual(body["status"], "READY")
        self.assertEqual(
            body["canonical_service_origin"],
            CANONICAL_FORGE_SERVICE_ORIGIN,
        )
        self.assertEqual(body["protocol_digest"], PROTOCOL)
        self.assertTrue(body["custody_uploads_ready"])
        self.assertTrue(body["video_derivation_runtime_configured"])
        self.assertTrue(body["expert_review_projection_configured"])
        self.assertTrue(body["field_dataset_admission_configured"])
        self.assertTrue(body["fault_episode_submission_configured"])
        self.assertFalse(body["production_authorized"])

    def test_health_reports_unconfigured_optional_components_without_upgrading_claims(self) -> None:
        status, _, raw = self._request(configured=False)
        body = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertFalse(body["custody_uploads_ready"])
        self.assertFalse(body["video_derivation_runtime_configured"])
        self.assertFalse(body["expert_review_projection_configured"])
        self.assertFalse(body["field_dataset_admission_configured"])
        self.assertFalse(body["fault_episode_submission_configured"])
        self.assertFalse(body["production_authorized"])

    def test_exact_musitu_web_origins_are_echoed_without_wildcard(self) -> None:
        self.assertEqual(
            ALLOWED_WEB_ORIGINS,
            frozenset(
                {
                    "https://mftintelligence.com",
                    "https://forge.mftintelligence.com",
                }
            ),
        )
        for origin in sorted(ALLOWED_WEB_ORIGINS):
            with self.subTest(origin=origin):
                status, headers, _ = self._request(headers={"Origin": origin})
                self.assertEqual(status, 200)
                self.assertEqual(headers["access-control-allow-origin"], origin)
                self.assertEqual(headers["vary"], "Origin")
                self.assertNotEqual(headers["access-control-allow-origin"], "*")

    def test_untrusted_origin_is_rejected_server_side(self) -> None:
        status, headers, raw = self._request(
            headers={"Origin": "https://attacker.example"}
        )
        body = json.loads(raw)
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "cors_origin_not_allowed")
        self.assertNotIn("access-control-allow-origin", headers)

    def test_allowed_preflight_is_narrow_and_credential_header_compatible(self) -> None:
        requested = "authorization, content-type, x-musitu-client-protocol"
        status, headers, raw = self._request(
            method="OPTIONS",
            path="/v1/field/assignments",
            headers={
                "Origin": "https://mftintelligence.com",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": requested,
            },
        )
        self.assertEqual(status, 204)
        self.assertEqual(raw, b"")
        self.assertEqual(
            headers["access-control-allow-origin"],
            "https://mftintelligence.com",
        )
        self.assertIn("GET", headers["access-control-allow-methods"])
        self.assertIn("POST", headers["access-control-allow-methods"])
        self.assertIn("PUT", headers["access-control-allow-methods"])
        returned_headers = {
            item.strip().lower()
            for item in headers["access-control-allow-headers"].split(",")
        }
        self.assertEqual(
            returned_headers,
            {"authorization", "content-type", "x-musitu-client-protocol"},
        )
        self.assertTrue(returned_headers.issubset(ALLOWED_CORS_HEADERS))
        self.assertEqual(headers["access-control-max-age"], "600")

    def test_preflight_rejects_untrusted_origin_unknown_header_and_method(self) -> None:
        cases = [
            (
                {
                    "Origin": "https://attacker.example",
                    "Access-Control-Request-Method": "GET",
                },
                403,
                "cors_origin_not_allowed",
            ),
            (
                {
                    "Origin": "https://mftintelligence.com",
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "x-not-allowed",
                },
                403,
                "cors_headers_not_allowed",
            ),
            (
                {
                    "Origin": "https://mftintelligence.com",
                    "Access-Control-Request-Method": "DELETE",
                },
                405,
                "cors_method_not_allowed",
            ),
        ]
        for headers_in, expected_status, expected_error in cases:
            with self.subTest(expected_error=expected_error):
                status, headers, raw = self._request(
                    method="OPTIONS",
                    headers=headers_in,
                )
                body = json.loads(raw)
                self.assertEqual(status, expected_status)
                self.assertEqual(body["error"], expected_error)
                if headers_in["Origin"] == "https://attacker.example":
                    self.assertNotIn("access-control-allow-origin", headers)

    def test_preflight_requires_origin(self) -> None:
        status, _, raw = self._request(
            method="OPTIONS",
            headers={"Access-Control-Request-Method": "GET"},
        )
        body = json.loads(raw)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "cors_origin_required")


if __name__ == "__main__":
    unittest.main()
