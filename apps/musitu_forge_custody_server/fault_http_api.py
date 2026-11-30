from __future__ import annotations

import json
from http import HTTPStatus
from urllib.parse import urlsplit

from .http_api import MAX_JSON_REQUEST_BYTES, ForgeMobileAuthorityHandler
from .json_nesting_policy import validate_json_nesting

CANONICAL_FORGE_SERVICE_ORIGIN = "https://forge.mftintelligence.com"
ALLOWED_WEB_ORIGINS = frozenset(
    {
        "https://mftintelligence.com",
        CANONICAL_FORGE_SERVICE_ORIGIN,
    }
)
ALLOWED_CORS_METHODS = frozenset({"GET", "POST", "PUT", "OPTIONS"})
ALLOWED_CORS_HEADERS = frozenset(
    {
        "accept",
        "authorization",
        "content-type",
        "x-musitu-client-protocol",
        "x-musitu-chunk-sha256",
    }
)


class _JsonPolicyError(ValueError):
    pass


def _strict_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise _JsonPolicyError("request_json_duplicate_key")
        value[key] = item
    return value


def _reject_json_constant(_value: str) -> object:
    raise _JsonPolicyError("request_json_nonfinite_number")


def _strict_json_float(value: str) -> float:
    number = float(value)
    if number == float("inf") or number == float("-inf"):
        raise _JsonPolicyError("request_json_nonfinite_number")
    return number


class FaultAwareForgeMobileAuthorityHandler(ForgeMobileAuthorityHandler):
    """Add V3 readiness, strict web-origin policy and V9 fault submission."""

    def _require_json_content_type(self) -> None:
        value = self._single_header("Content-Type")
        if not value:
            raise ValueError("content_type_header_required")
        parts = [part.strip() for part in value.split(";")]
        if parts[0].lower() != "application/json":
            raise ValueError("content_type_json_required")
        if len(parts) == 1:
            return
        if len(parts) != 2:
            raise ValueError("content_type_json_required")
        name, separator, raw_charset = parts[1].partition("=")
        charset = raw_charset.strip()
        if len(charset) >= 2 and charset[0] == charset[-1] == '"':
            charset = charset[1:-1].strip()
        if (
            not separator
            or name.strip().lower() != "charset"
            or charset.lower() != "utf-8"
        ):
            raise ValueError("content_type_json_required")

    def _read_json(self) -> dict[str, object]:
        raw = self._read_body(maximum_bytes=MAX_JSON_REQUEST_BYTES)
        self._require_json_content_type()
        validate_json_nesting(raw)
        try:
            decoded = json.loads(
                raw,
                object_pairs_hook=_strict_json_object,
                parse_constant=_reject_json_constant,
                parse_float=_strict_json_float,
            )
        except _JsonPolicyError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError("request_json_invalid") from exc
        if not isinstance(decoded, dict):
            raise ValueError("request_json_object_required")
        return decoded

    def end_headers(self) -> None:
        headers = getattr(self, "headers", None)
        origins = headers.get_all("Origin") if headers is not None else []
        origins = origins or []
        if len(origins) == 1:
            origin = origins[0].strip()
            if origin in ALLOWED_WEB_ORIGINS:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
        super().end_headers()

    def _origin_permitted(self) -> bool:
        try:
            origin = self._single_header("Origin")
        except Exception as exc:
            self._handle_failure(exc)
            return False
        if not origin or origin in ALLOWED_WEB_ORIGINS:
            return True
        self._error(HTTPStatus.FORBIDDEN, "cors_origin_not_allowed")
        return False

    def do_OPTIONS(self) -> None:
        try:
            self._require_no_request_body()
        except Exception as exc:
            self._handle_failure(exc)
            return
        try:
            origin = self._single_header("Origin")
            requested_method = self._single_header(
                "Access-Control-Request-Method"
            ).upper()
            raw_headers = self._single_header("Access-Control-Request-Headers")
        except Exception as exc:
            self._handle_failure(exc)
            return
        if not origin:
            self._error(HTTPStatus.BAD_REQUEST, "cors_origin_required")
            return
        if origin not in ALLOWED_WEB_ORIGINS:
            self._error(HTTPStatus.FORBIDDEN, "cors_origin_not_allowed")
            return

        if requested_method not in ALLOWED_CORS_METHODS - {"OPTIONS"}:
            self._error(HTTPStatus.METHOD_NOT_ALLOWED, "cors_method_not_allowed")
            return

        requested_headers = {
            value.strip().lower()
            for value in raw_headers.split(",")
            if value.strip()
        }
        if not requested_headers.issubset(ALLOWED_CORS_HEADERS):
            self._error(HTTPStatus.FORBIDDEN, "cors_headers_not_allowed")
            return

        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Access-Control-Allow-Methods",
            ", ".join(sorted(ALLOWED_CORS_METHODS - {"OPTIONS"})),
        )
        if requested_headers:
            self.send_header(
                "Access-Control-Allow-Headers",
                ", ".join(sorted(requested_headers)),
            )
        self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()

    def do_GET(self) -> None:
        if not self._origin_permitted():
            return
        parsed = urlsplit(self.path)
        if parsed.path != "/v1/health":
            super().do_GET()
            return
        try:
            self._require_no_request_body()
        except Exception as exc:
            self._handle_failure(exc)
            return
        runtime = self.server.runtime
        uploads = getattr(runtime, "uploads", None)
        self._json(
            {
                "schema": "musitu.forge.health.v1",
                "status": "READY",
                "canonical_service_origin": CANONICAL_FORGE_SERVICE_ORIGIN,
                "protocol_digest": runtime.bridge.required_protocol_digest,
                "custody_uploads_ready": uploads is not None,
                "video_derivation_runtime_configured": bool(
                    getattr(uploads, "derivation_runtime", None)
                ),
                "expert_review_projection_configured": (
                    getattr(runtime, "review_projection", None) is not None
                ),
                "field_dataset_admission_configured": (
                    getattr(runtime, "field_dataset_admission", None) is not None
                ),
                "fault_episode_submission_configured": (
                    getattr(runtime, "fault_episode_submission", None) is not None
                ),
                "production_authorized": False,
            }
        )

    def do_POST(self) -> None:
        if not self._origin_permitted():
            return
        parsed = urlsplit(self.path)
        if parsed.path != "/v1/field/fault-episodes":
            super().do_POST()
            return
        try:
            technician_id = self._authenticated_technician()
            store = getattr(self.server.runtime, "fault_episode_submission", None)
            signer = getattr(self.server.runtime, "field_dataset_signer", None)
            if store is None or signer is None:
                self._error(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    "fault_episode_submission_not_configured",
                )
                return
            payload = store.submit(
                technician_id=technician_id,
                body=self._read_json(),
            )
            signed = signer.sign_envelope(
                payload,
                schema="musitu.forge.signed_fault_episode_submission.v1",
            )
            self._json(signed, status=HTTPStatus.CREATED)
        except Exception as exc:
            self._handle_failure(exc)

    def do_PUT(self) -> None:
        if not self._origin_permitted():
            return
        super().do_PUT()
