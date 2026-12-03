from __future__ import annotations

import json
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping
from urllib.parse import parse_qs, urlsplit

from .authority_bridge import ExternalEd25519Signer, QualifiedFieldPilotAuthorityBridge
from .field_dataset_admission import FieldDatasetAdmissionStore
from .json_nesting_policy import validate_json_nesting
from .review_projection import QualifiedReviewStatusProjection, unconfigured_review_status
from .session_authority import DeviceSessionAuthority
from .upload_custody import UploadCustodyStore, VideoDerivationPending

MAX_JSON_REQUEST_BYTES = 32_768
MAX_UPLOAD_CHUNK_BYTES = 512 * 1024
# An error answered before the declared request body is read leaves those bytes
# unread when the connection closes, and TCP then resets the connection. A proxy
# in front of this origin can lose the already-sent response to that reset and
# report a transport failure instead (the live Modal relay turned a contracted
# 503 into HTTP 500). Before closing, discard at most the largest body any route
# accepts, within a short deadline. Larger or unframed bodies are never drained.
MAX_LINGERING_DRAIN_BYTES = MAX_UPLOAD_CHUNK_BYTES
LINGERING_DRAIN_SECONDS = 2.0
MAX_QUERY_FIELDS = 16
_QUERY_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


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


class ForgeMobileAuthorityRuntime:
    def __init__(
        self,
        *,
        bridge: QualifiedFieldPilotAuthorityBridge,
        sessions: DeviceSessionAuthority,
        assignment_signer: ExternalEd25519Signer,
        uploads: UploadCustodyStore | None = None,
        review_projection: QualifiedReviewStatusProjection | None = None,
        review_signer: ExternalEd25519Signer | None = None,
        field_dataset_admission: FieldDatasetAdmissionStore | None = None,
        field_dataset_signer: ExternalEd25519Signer | None = None,
    ) -> None:
        self.bridge = bridge
        self.sessions = sessions
        self.assignment_signer = assignment_signer
        self.uploads = uploads
        self.review_projection = review_projection
        self.review_signer = review_signer
        self.field_dataset_admission = field_dataset_admission
        self.field_dataset_signer = field_dataset_signer

    def signed_assignments(self, technician_id: str) -> dict[str, Any]:
        rows = self.bridge.assignments_for_technician(technician_id)
        return {
            "schema": "musitu.forge.assignment_batch.v1",
            "assignments": [
                self.assignment_signer.sign_envelope(
                    row,
                    schema="musitu.forge.signed_assignment.v1",
                )
                for row in rows
            ],
        }

    def signed_status(
        self,
        technician_id: str,
        assignment_id: str,
    ) -> dict[str, Any]:
        payload = self.bridge.authority_status(
            technician_id=technician_id,
            assignment_id=assignment_id,
        )
        return self.assignment_signer.sign_envelope(
            payload,
            schema="musitu.forge.signed_authority_status.v1",
        )

    def signed_review_status(self, *, episode_id: str = "") -> dict[str, Any]:
        signer = self.review_signer
        if signer is None:
            raise RuntimeError("review_status_signer_not_configured")
        projection = self.review_projection
        payload = (
            projection.status(episode_id=episode_id)
            if projection is not None
            else unconfigured_review_status(
                required_protocol_digest=self.bridge.required_protocol_digest,
            )
        )
        return signer.sign_envelope(
            payload,
            schema="musitu.forge.signed_review_authority_status.v1",
        )

    def signed_field_dataset_admission(
        self,
        *,
        technician_id: str,
        evidence_id: str,
    ) -> dict[str, Any]:
        admission = self.field_dataset_admission
        signer = self.field_dataset_signer
        if admission is None or signer is None:
            raise RuntimeError("field_dataset_admission_not_configured")
        payload = admission.admit(
            evidence_id=evidence_id,
            technician_id=technician_id,
        )
        return signer.sign_envelope(
            payload,
            schema="musitu.forge.signed_field_dataset_admission.v1",
        )


class ForgeMobileAuthorityServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        address: tuple[str, int],
        runtime: ForgeMobileAuthorityRuntime,
        *,
        max_request_workers: int = 32,
        request_queue_size: int = 64,
        socket_timeout_seconds: float = 30.0,
    ) -> None:
        if max_request_workers < 1 or max_request_workers > 256:
            raise ValueError("max_request_workers_out_of_bounds")
        if request_queue_size < 1 or request_queue_size > 1024:
            raise ValueError("request_queue_size_out_of_bounds")
        if socket_timeout_seconds < 1 or socket_timeout_seconds > 300:
            raise ValueError("socket_timeout_seconds_out_of_bounds")
        self.runtime = runtime
        self.max_request_workers = max_request_workers
        self.request_queue_size = request_queue_size
        self.socket_timeout_seconds = float(socket_timeout_seconds)
        self._request_slots = threading.BoundedSemaphore(max_request_workers)
        super().__init__(address, ForgeMobileAuthorityHandler)

    def get_request(self):
        request, client_address = super().get_request()
        request.settimeout(self.socket_timeout_seconds)
        return request, client_address

    def process_request(self, request, client_address) -> None:
        # Backpressure happens before a new request thread is created, so a
        # slow-client flood cannot grow the worker set without bound.
        self._request_slots.acquire()
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()


class ForgeMobileAuthorityHandler(BaseHTTPRequestHandler):
    server: ForgeMobileAuthorityServer
    protocol_version = "HTTP/1.1"
    server_version = "MUSITU-FORGE-Authority"
    sys_version = ""
    # Declared request-body bytes of the current request that no route has read.
    _pending_body_length = 0

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def handle_one_request(self) -> None:
        self._pending_body_length = 0
        try:
            super().handle_one_request()
        finally:
            if self.close_connection:
                self._drain_unread_request_body()

    def _drainable_declared_body_length(self) -> int:
        # Only a single, canonical Content-Length within the largest accepted body
        # is drained. Expect requests are never drained: this server does not
        # invite their body (see handle_expect_100), so waiting for it would only
        # hold the connection open.
        if self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Expect"):
            return 0
        values = self.headers.get_all("Content-Length") or []
        if len(values) != 1:
            return 0
        raw = values[0].strip()
        if not raw or len(raw) > 10 or not raw.isascii() or not raw.isdigit():
            return 0
        length = int(raw)
        return length if 0 < length <= MAX_LINGERING_DRAIN_BYTES else 0

    def _drain_unread_request_body(self) -> None:
        remaining = self._pending_body_length
        self._pending_body_length = 0
        if remaining <= 0:
            return
        deadline = time.monotonic() + LINGERING_DRAIN_SECONDS
        # read1() performs at most one socket read, so each wait is bounded by
        # the remaining budget; an unbuffered rfile is read directly.
        read = getattr(self.rfile, "read1", None) or self.rfile.read
        try:
            while remaining > 0:
                budget = deadline - time.monotonic()
                if budget <= 0:
                    return
                self.connection.settimeout(budget)
                chunk = read(min(remaining, 65_536))
                if not chunk:
                    return
                remaining -= len(chunk)
        except (OSError, ValueError):
            # Timed out, reset or already closed: the connection is being
            # discarded either way and the response has already been written.
            return

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        # BaseHTTPRequestHandler emits stock HTML for parser-level failures and
        # unsupported methods. Normalize every base-generated error through the
        # MUSITU JSON/security-header/connection-close contract instead.
        error_codes = {
            HTTPStatus.BAD_REQUEST: "http_request_invalid",
            HTTPStatus.REQUEST_URI_TOO_LONG: "request_target_too_long",
            HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE: "request_headers_too_large",
            HTTPStatus.HTTP_VERSION_NOT_SUPPORTED: "http_version_not_supported",
            HTTPStatus.NOT_IMPLEMENTED: "method_not_implemented",
        }
        self._method_error(
            code,
            error_codes.get(code, "http_protocol_error"),
        )

    def handle_expect_100(self) -> bool:
        # Do not invite a client to transmit a request body before MUSITU has
        # validated and authorized the request. This origin API does not rely
        # on Expect: 100-continue, so fail the expectation closed.
        self.close_connection = True
        self._error(HTTPStatus.EXPECTATION_FAILED, "expectation_not_supported")
        return False

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        self._pending_body_length = self._drainable_declared_body_length()
        try:
            # HTTP/0.9 has no response-header model and would bypass every
            # MUSITU response-security header. Reject it before route handling.
            if self.request_version == "HTTP/0.9":
                self._method_error(
                    HTTPStatus.HTTP_VERSION_NOT_SUPPORTED,
                    "http_version_not_supported",
                )
                return False
            # BaseHTTPRequestHandler only invokes handle_expect_100 for the
            # canonical 100-continue token. Reject every other Expect form too.
            if self.headers.get_all("Expect"):
                self.close_connection = True
                self._error(HTTPStatus.EXPECTATION_FAILED, "expectation_not_supported")
                return False
            # The authority server is an origin server, not an HTTP forward proxy.
            # Reject absolute-form and network-path targets so request routing cannot
            # depend on disagreement between the request target and Host.
            if not self.path.startswith("/") or self.path.startswith("//"):
                raise ValueError("request_target_form_invalid")
            target = urlsplit(self.path)
            if target.fragment:
                raise ValueError("request_target_fragment_invalid")
            # State-changing routes in this API do not define query parameters.
            # Reject even an empty query delimiter so authorization/routing cannot
            # silently ignore attacker-controlled request-target material.
            if self.command in {"POST", "PUT"} and "?" in self.path:
                raise ValueError("request_query_not_allowed")
            if target.path != "/" and (
                target.path.endswith("/") or "//" in target.path
            ):
                raise ValueError("request_path_noncanonical")
            if self.request_version == "HTTP/1.1":
                hosts = self.headers.get_all("Host") or []
                if not hosts:
                    raise ValueError("host_header_required")
                if len(hosts) > 1:
                    raise ValueError("host_header_ambiguous")
                if not hosts[0].strip():
                    raise ValueError("host_header_required")
        except Exception as exc:
            self._handle_failure(exc)
            return False
        return True

    def _headers(
        self,
        status: int,
        length: int,
        *,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        if length or status != HTTPStatus.NO_CONTENT:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()

    def _json(self, value: Mapping[str, Any], *, status: int = 200) -> None:
        body = (
            json.dumps(dict(value), sort_keys=True, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        self._headers(status, len(body))
        self.wfile.write(body)

    def _empty(self, *, status: int = HTTPStatus.NO_CONTENT) -> None:
        self._headers(status, 0)

    def _error(self, status: int, code: str) -> None:
        # Errors may occur before a declared request body has been consumed
        # (for example failed bearer authentication). Closing the connection
        # prevents unread attacker-controlled bytes from being interpreted as
        # a subsequent HTTP/1.1 request on this same socket.
        self.close_connection = True
        self._json(
            {
                "schema": "musitu.forge.api_error.v1",
                "error": code,
            },
            status=status,
        )

    def _method_error(
        self,
        status: int,
        code: str,
        *,
        allow: bool = False,
    ) -> None:
        self.close_connection = True
        # Parser errors can occur before BaseHTTPRequestHandler has accepted a
        # request version (including while request_version is HTTP/0.9 or empty).
        # Emit error responses using this server's HTTP/1.1 response protocol so
        # status and security headers are never silently suppressed.
        if getattr(self, "request_version", "") in {"", "HTTP/0.9"}:
            self.request_version = self.protocol_version
        body = (
            json.dumps(
                {
                    "schema": "musitu.forge.api_error.v1",
                    "error": code,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        ).encode("utf-8")
        self._headers(
            status,
            len(body),
            extra_headers={"Allow": "GET, POST, PUT"} if allow else None,
        )
        # HEAD is intentionally unsupported, but its response still follows the
        # HTTP no-body rule while advertising the representation length.
        if self.command != "HEAD":
            self.wfile.write(body)

    def _method_not_allowed(self) -> None:
        self._method_error(
            HTTPStatus.METHOD_NOT_ALLOWED,
            "method_not_allowed",
            allow=True,
        )

    # Recognized methods that this origin API intentionally does not implement.
    # Unknown extension methods are normalized through send_error() above.
    do_HEAD = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed
    do_CONNECT = _method_not_allowed
    do_TRACE = _method_not_allowed

    def _single_header(self, name: str) -> str:
        values = self.headers.get_all(name) or []
        if len(values) > 1:
            code = name.lower().replace("-", "_")
            raise ValueError(f"{code}_header_ambiguous")
        return values[0].strip() if values else ""

    def _protocol_ok(self) -> bool:
        return (
            self._single_header("X-MUSITU-Client-Protocol")
            == self.server.runtime.bridge.required_protocol_digest
        )

    def _bearer(self) -> str:
        header = self._single_header("Authorization")
        if not header.startswith("Bearer "):
            raise PermissionError("bearer_required")
        return header[7:]

    def _authenticated_technician(self) -> str:
        if not self._protocol_ok():
            raise PermissionError("protocol_digest_mismatch")
        return self.server.runtime.sessions.authenticate(self._bearer())

    def _status_session_technician(self) -> str:
        if not self._protocol_ok():
            raise PermissionError("protocol_digest_mismatch")
        return self.server.runtime.sessions.identify_for_authority_status(
            self._bearer()
        )

    def _validated_content_length(self, *, required: bool) -> int:
        # This server intentionally does not implement chunked request decoding.
        # Accepting Transfer-Encoding alongside Content-Length would create
        # ambiguous message framing across clients, proxies and this parser.
        if self.headers.get_all("Transfer-Encoding"):
            raise ValueError("transfer_encoding_not_supported")

        values = self.headers.get_all("Content-Length") or []
        if len(values) > 1:
            raise ValueError("content_length_ambiguous")
        if not values:
            if required:
                raise ValueError("content_length_required")
            return 0

        raw = values[0].strip()
        if (
            not raw
            or len(raw) > 10
            or not raw.isascii()
            or not raw.isdigit()
            or (len(raw) > 1 and raw.startswith("0"))
        ):
            raise ValueError("content_length_invalid")
        return int(raw)

    def _require_no_request_body(self) -> None:
        if self._validated_content_length(required=False) != 0:
            raise ValueError("request_body_not_allowed")

    def _read_body(self, *, maximum_bytes: int) -> bytes:
        length = self._validated_content_length(required=True)
        if length <= 0 or length > maximum_bytes:
            raise ValueError("request_size_invalid")
        # From here the route owns the body; a short read means the peer stopped
        # sending, so there is nothing left to drain on close.
        self._pending_body_length = 0
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("request_body_incomplete")
        return raw

    def _read_json(self) -> dict[str, Any]:
        raw = self._read_body(maximum_bytes=MAX_JSON_REQUEST_BYTES)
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

    def _uploads(self) -> UploadCustodyStore:
        uploads = self.server.runtime.uploads
        if uploads is None:
            raise RuntimeError("custody_upload_store_not_configured")
        return uploads

    @staticmethod
    def _parts(path: str) -> list[str]:
        return [part for part in path.split("/") if part]

    @staticmethod
    def _parse_query(query_string: str) -> dict[str, list[str]]:
        # Query parsing happens before endpoint authentication. Bound the number
        # of fields before percent-decoding/allocation so an unauthenticated
        # request cannot force unbounded parse_qs work within the request-line cap.
        if query_string and query_string.count("&") + 1 > MAX_QUERY_FIELDS:
            raise ValueError("query_field_count_exceeded")
        if not query_string.isascii():
            raise ValueError("query_ascii_required")
        for index, char in enumerate(query_string):
            if char != "%":
                continue
            if (
                index + 2 >= len(query_string)
                or query_string[index + 1] not in _QUERY_HEX_DIGITS
                or query_string[index + 2] not in _QUERY_HEX_DIGITS
            ):
                raise ValueError("query_percent_encoding_invalid")
        try:
            return parse_qs(
                query_string,
                keep_blank_values=True,
                encoding="utf-8",
                errors="strict",
            )
        except UnicodeDecodeError as exc:
            raise ValueError("query_utf8_invalid") from exc

    @staticmethod
    def _single_query_value(
        query: Mapping[str, list[str]],
        name: str,
        *,
        default: str = "",
    ) -> str:
        values = query.get(name) or []
        if len(values) > 1:
            raise ValueError(f"{name}_query_ambiguous")
        return values[0] if values else default

    @staticmethod
    def _require_allowed_query_keys(
        query: Mapping[str, list[str]],
        allowed: set[str],
    ) -> None:
        if any(name not in allowed for name in query):
            raise ValueError("query_parameter_not_allowed")

    def _handle_failure(self, exc: Exception) -> None:
        if isinstance(exc, VideoDerivationPending):
            self._error(HTTPStatus.TOO_EARLY, str(exc))
        elif isinstance(exc, FileExistsError):
            self._error(HTTPStatus.CONFLICT, "upload_chunk_already_exists")
        elif isinstance(exc, OSError) and exc.errno is not None:
            # An operating-system failure (for example EPERM from a filesystem
            # that cannot create hard links) is a server fault, not an
            # authorization decision, even when Python raises it as
            # PermissionError. Its text carries internal paths and identifiers,
            # so it is never echoed to the client.
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal_server_error")
        elif isinstance(exc, PermissionError):
            self._error(HTTPStatus.UNAUTHORIZED, str(exc))
        elif isinstance(exc, RuntimeError) and str(exc) in {
            "custody_upload_store_not_configured",
            "review_status_signer_not_configured",
            "field_dataset_admission_not_configured",
        }:
            self._error(HTTPStatus.SERVICE_UNAVAILABLE, str(exc))
        elif isinstance(exc, (ValueError, KeyError)):
            self._error(HTTPStatus.BAD_REQUEST, str(exc))
        else:
            self._error(HTTPStatus.INTERNAL_SERVER_ERROR, "internal_server_error")

    def do_GET(self) -> None:
        try:
            self._require_no_request_body()
        except Exception as exc:
            self._handle_failure(exc)
            return
        parsed = urlsplit(self.path)
        try:
            if parsed.path == "/v1/health":
                if "?" in self.path:
                    raise ValueError("request_query_not_allowed")
                self._json(
                    {
                        "schema": "musitu.forge.health.v1",
                        "status": "READY",
                        "custody_uploads_ready": self.server.runtime.uploads is not None,
                        "expert_review_projection_configured": (
                            self.server.runtime.review_projection is not None
                        ),
                        "field_dataset_admission_configured": (
                            self.server.runtime.field_dataset_admission is not None
                        ),
                        "production_authorized": False,
                    }
                )
                return
            query = self._parse_query(parsed.query)
            if parsed.path == "/v1/field/authority-status":
                self._require_allowed_query_keys(
                    query, {"technician_id", "assignment_id"}
                )
                technician_id = self._status_session_technician()
                supplied_tech = self._single_query_value(
                    query, "technician_id", default=technician_id
                )
                if supplied_tech != technician_id:
                    raise PermissionError("technician_session_mismatch")
                assignment_id = self._single_query_value(query, "assignment_id")
                if not assignment_id:
                    raise ValueError("assignment_id_required")
                self._json(
                    self.server.runtime.signed_status(
                        technician_id,
                        assignment_id,
                    )
                )
                return

            technician_id = self._authenticated_technician()
            supplied_tech = self._single_query_value(
                query, "technician_id", default=technician_id
            )
            if supplied_tech != technician_id:
                raise PermissionError("technician_session_mismatch")
            if parsed.path == "/v1/field/assignments":
                self._require_allowed_query_keys(query, {"technician_id"})
                self._json(self.server.runtime.signed_assignments(technician_id))
                return
            if parsed.path == "/v1/field/review-status":
                self._require_allowed_query_keys(
                    query, {"technician_id", "episode_id"}
                )
                episode_id = self._single_query_value(query, "episode_id")
                self._json(
                    self.server.runtime.signed_review_status(
                        episode_id=episode_id,
                    )
                )
                return
            parts = self._parts(parsed.path)
            if len(parts) == 4 and parts[:3] == ["v1", "custody", "uploads"]:
                self._require_allowed_query_keys(query, {"technician_id"})
                self._json(self._uploads().resume(parts[3], technician_id))
                return
            self._error(HTTPStatus.NOT_FOUND, "route_not_found")
        except Exception as exc:
            self._handle_failure(exc)

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/v1/device/session":
            try:
                if not self._protocol_ok():
                    raise ValueError("protocol_digest_mismatch")
                body = self._read_json()
                if body.get("schema") != "musitu.forge.device_activation_request.v1":
                    raise ValueError("activation_request_schema_invalid")
                if body.get("protocol_digest") != self.server.runtime.bridge.required_protocol_digest:
                    raise ValueError("activation_protocol_digest_mismatch")
                session = self.server.runtime.sessions.activate(
                    activation_code=str(body.get("activation_code") or ""),
                    device_label=str(body.get("device_label") or ""),
                )
                self._json(
                    {
                        "schema": "musitu.forge.device_session.v1",
                        "access_token": session.token,
                        "technician_id": session.technician_id,
                        "expires_at": session.expires_at.isoformat(),
                    },
                    status=HTTPStatus.CREATED,
                )
            except Exception as exc:
                self._handle_failure(exc)
            return

        if parsed.path == "/v1/device/session/revoke":
            try:
                self._require_no_request_body()
                if not self._protocol_ok():
                    raise ValueError("protocol_digest_mismatch")
                self.server.runtime.sessions.revoke_session(
                    self._bearer(),
                    reason="device_logout",
                )
                self._empty()
            except Exception as exc:
                self._handle_failure(exc)
            return

        try:
            technician_id = self._authenticated_technician()
            parts = self._parts(parsed.path)
            if parts == ["v1", "field", "dataset", "admit"]:
                body = self._read_json()
                if body.get("schema") != "musitu.forge.field_dataset_admission_request.v1":
                    raise ValueError("field_dataset_admission_request_schema_invalid")
                evidence_id = str(body.get("evidence_id") or "").strip()
                if not evidence_id:
                    raise ValueError("evidence_id_required")
                self._json(
                    self.server.runtime.signed_field_dataset_admission(
                        technician_id=technician_id,
                        evidence_id=evidence_id,
                    ),
                    status=HTTPStatus.CREATED,
                )
                return
            if parts == ["v1", "custody", "uploads"]:
                self._json(
                    self._uploads().initiate(technician_id, self._read_json()),
                    status=HTTPStatus.CREATED,
                )
                return
            if (
                len(parts) == 5
                and parts[:3] == ["v1", "custody", "uploads"]
                and parts[4] == "commit"
            ):
                self._json(
                    self._uploads().commit(parts[3], technician_id, self._read_json()),
                    status=HTTPStatus.CREATED,
                )
                return
            self._error(HTTPStatus.NOT_FOUND, "route_not_found")
        except Exception as exc:
            self._handle_failure(exc)

    def do_PUT(self) -> None:
        parsed = urlsplit(self.path)
        try:
            technician_id = self._authenticated_technician()
            parts = self._parts(parsed.path)
            if not (
                len(parts) == 6
                and parts[:3] == ["v1", "custody", "uploads"]
                and parts[4] == "chunks"
            ):
                self._error(HTTPStatus.NOT_FOUND, "route_not_found")
                return
            if not parts[5].isdigit():
                raise ValueError("chunk_index_invalid")
            chunk_sha = self._single_header("X-MUSITU-Chunk-SHA256")
            body = self._read_body(maximum_bytes=MAX_UPLOAD_CHUNK_BYTES)
            self._uploads().put_chunk(
                parts[3],
                technician_id,
                int(parts[5]),
                body,
                chunk_sha,
            )
            self._empty()
        except Exception as exc:
            self._handle_failure(exc)
