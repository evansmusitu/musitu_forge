#!/usr/bin/env python3
"""Verify the observed FORGE service contract at forge.mftintelligence.com.

This probe is intentionally unauthenticated and read-only. It verifies only the
public HTTPS health surface and the browser preflight contract. It never accepts
activation codes, bearer tokens, private signing keys or publisher credentials.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

CANONICAL_ORIGIN = "https://forge.mftintelligence.com"
WEB_APP_ORIGIN = "https://mftintelligence.com"
HEALTH_URL = f"{CANONICAL_ORIGIN}/v1/health"
PREFLIGHT_URL = f"{CANONICAL_ORIGIN}/v1/field/assignments"
EXPECTED_PROTOCOL_DIGEST = (
    "c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de"
)

REQUIRED_FALSE_CLAIMS = ("production_authorized",)
OPTIONAL_COMPONENT_FLAGS = (
    "video_derivation_runtime_configured",
    "expert_review_projection_configured",
    "field_dataset_admission_configured",
    "fault_episode_submission_configured",
)
EXPECTED_PREFLIGHT_HEADERS = frozenset(
    {"authorization", "content-type", "x-musitu-client-protocol"}
)


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise RuntimeError(code)


def _open(
    url: str,
    *,
    timeout: float,
    method: str = "GET",
    headers: dict[str, str] | None = None,
) -> tuple[object, bytes]:
    context = ssl.create_default_context()
    request_headers = {
        "Accept": "application/json",
        "User-Agent": "MUSITU-FORGE-domain-verifier/2",
    }
    request_headers.update(headers or {})
    request = urllib.request.Request(
        url,
        headers=request_headers,
        method=method,
    )
    response = urllib.request.urlopen(request, timeout=timeout, context=context)
    body = response.read(131_073)
    _require(len(body) <= 131_072, "response_too_large")
    return response, body


def _verify_health_response(response: object, raw: bytes) -> dict[str, object]:
    final_url = response.geturl()  # type: ignore[attr-defined]
    _require(final_url == HEALTH_URL, "health_redirect_or_origin_mismatch")
    _require(response.status == 200, "health_http_status_invalid")  # type: ignore[attr-defined]

    headers = response.headers  # type: ignore[attr-defined]
    content_type = headers.get("Content-Type", "").lower()
    _require(content_type.startswith("application/json"), "health_content_type_invalid")
    _require(headers.get("Cache-Control", "") == "no-store", "cache_control_invalid")
    _require(
        headers.get("X-Content-Type-Options", "") == "nosniff",
        "content_type_options_invalid",
    )
    _require(headers.get("Referrer-Policy", "") == "no-referrer", "referrer_policy_invalid")
    _require(
        headers.get("Access-Control-Allow-Origin", "") == WEB_APP_ORIGIN,
        "health_cors_origin_mismatch",
    )
    _require(
        headers.get("Access-Control-Allow-Origin", "") != "*",
        "health_cors_wildcard_forbidden",
    )

    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("health_json_invalid") from exc
    _require(isinstance(payload, dict), "health_json_object_required")
    _require(payload.get("schema") == "musitu.forge.health.v1", "health_schema_invalid")
    _require(payload.get("status") == "READY", "health_status_not_ready")
    _require(
        payload.get("canonical_service_origin") == CANONICAL_ORIGIN,
        "canonical_service_origin_mismatch",
    )
    _require(
        payload.get("protocol_digest") == EXPECTED_PROTOCOL_DIGEST,
        "protocol_digest_mismatch",
    )
    _require(payload.get("custody_uploads_ready") is True, "custody_uploads_not_ready")
    for name in REQUIRED_FALSE_CLAIMS:
        _require(payload.get(name) is False, f"unearned_claim_upgraded:{name}")
    return payload


def _verify_preflight(timeout: float) -> None:
    response, raw = _open(
        PREFLIGHT_URL,
        timeout=timeout,
        method="OPTIONS",
        headers={
            "Origin": WEB_APP_ORIGIN,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": (
                "authorization, content-type, x-musitu-client-protocol"
            ),
        },
    )
    _require(response.geturl() == PREFLIGHT_URL, "preflight_redirect_or_origin_mismatch")  # type: ignore[attr-defined]
    _require(response.status == 204, "preflight_http_status_invalid")  # type: ignore[attr-defined]
    _require(raw == b"", "preflight_body_must_be_empty")
    headers = response.headers  # type: ignore[attr-defined]
    _require(
        headers.get("Access-Control-Allow-Origin", "") == WEB_APP_ORIGIN,
        "preflight_cors_origin_mismatch",
    )
    _require(
        headers.get("Access-Control-Allow-Origin", "") != "*",
        "preflight_cors_wildcard_forbidden",
    )
    methods = {
        item.strip().upper()
        for item in headers.get("Access-Control-Allow-Methods", "").split(",")
        if item.strip()
    }
    _require({"GET", "POST", "PUT"}.issubset(methods), "preflight_methods_incomplete")
    allowed_headers = {
        item.strip().lower()
        for item in headers.get("Access-Control-Allow-Headers", "").split(",")
        if item.strip()
    }
    _require(
        EXPECTED_PREFLIGHT_HEADERS.issubset(allowed_headers),
        "preflight_headers_incomplete",
    )
    _require(headers.get("Cache-Control", "") == "no-store", "preflight_cache_control_invalid")
    _require(
        headers.get("X-Content-Type-Options", "") == "nosniff",
        "preflight_content_type_options_invalid",
    )
    _require(headers.get("Referrer-Policy", "") == "no-referrer", "preflight_referrer_policy_invalid")


def verify(*, timeout: float, require_complete_field_stack: bool) -> dict[str, object]:
    response, raw = _open(
        HEALTH_URL,
        timeout=timeout,
        headers={"Origin": WEB_APP_ORIGIN},
    )
    payload = _verify_health_response(response, raw)
    _verify_preflight(timeout)

    if require_complete_field_stack:
        for name in OPTIONAL_COMPONENT_FLAGS:
            _require(payload.get(name) is True, f"field_stack_component_not_ready:{name}")

    observed_at = datetime.now(timezone.utc).isoformat()
    return {
        "schema": "musitu.forge.domain_deployment_probe.v2",
        "observed_at": observed_at,
        "canonical_origin": CANONICAL_ORIGIN,
        "web_app_origin": WEB_APP_ORIGIN,
        "health_url": HEALTH_URL,
        "preflight_url": PREFLIGHT_URL,
        "http_status": response.status,  # type: ignore[attr-defined]
        "protocol_digest": EXPECTED_PROTOCOL_DIGEST,
        "health_body_sha256": hashlib.sha256(raw).hexdigest(),
        "web_cors_verified": True,
        "cors_wildcard_used": False,
        "custody_uploads_ready": payload.get("custody_uploads_ready") is True,
        "video_derivation_runtime_configured": payload.get(
            "video_derivation_runtime_configured"
        )
        is True,
        "expert_review_projection_configured": payload.get(
            "expert_review_projection_configured"
        )
        is True,
        "field_dataset_admission_configured": payload.get(
            "field_dataset_admission_configured"
        )
        is True,
        "fault_episode_submission_configured": payload.get(
            "fault_episode_submission_configured"
        )
        is True,
        "production_authorized": False,
        "complete_field_stack_required": require_complete_field_stack,
        "result": "PASS",
        "claim_boundary": (
            "Observed certificate-verified HTTPS health and exact browser CORS compatibility only; "
            "signing authority, production authorization, real field evidence, external expert/evaluation "
            "evidence, commercial sealing and superiority are not inferred."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument(
        "--require-complete-field-stack",
        action="store_true",
        help="Also require video derivation, review projection, dataset admission and fault submission to be configured.",
    )
    args = parser.parse_args()
    if args.timeout <= 0 or args.timeout > 60:
        raise SystemExit("timeout must be >0 and <=60 seconds")
    try:
        result = verify(
            timeout=args.timeout,
            require_complete_field_stack=args.require_complete_field_stack,
        )
    except (RuntimeError, urllib.error.URLError, TimeoutError) as exc:
        print(
            json.dumps(
                {
                    "schema": "musitu.forge.domain_deployment_probe.v2",
                    "canonical_origin": CANONICAL_ORIGIN,
                    "web_app_origin": WEB_APP_ORIGIN,
                    "health_url": HEALTH_URL,
                    "preflight_url": PREFLIGHT_URL,
                    "result": "FAIL",
                    "error": str(exc),
                    "production_authorized": False,
                },
                sort_keys=True,
            )
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
