from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .authority_bridge import sha256_json

_SAFE_EPISODE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class QualifiedReviewStatusProjection:
    """Read-only projection over qualified V9 expert-review custody.

    This adapter never registers credentials, submits reviews, creates consensus,
    or records field-evaluation receipts. It exposes only the status already
    present in externally configured V9 custody stores.
    """

    def __init__(
        self,
        *,
        credential_store: Any,
        review_ledger: Any,
        required_protocol_digest: str,
    ) -> None:
        self.credential_store = credential_store
        self.review_ledger = review_ledger
        self.required_protocol_digest = required_protocol_digest

    def status(self, *, episode_id: str = "") -> dict[str, Any]:
        episode = episode_id.strip()
        if episode and not _SAFE_EPISODE_ID.fullmatch(episode):
            raise ValueError("episode_id_unsafe")

        credential_problems = tuple(self.credential_store.verify())
        review_problems = tuple(self.review_ledger.verify_ledger())
        credential_valid = not credential_problems
        review_valid = not review_problems
        credentials = (
            tuple(self.credential_store.active_credentials())
            if credential_valid
            else ()
        )

        consensus_accepted = False
        consensus_reason = "episode_id_not_requested"
        consensus_reference = ""
        consensus_semantic_digest = ""
        reviewer_count = 0
        organization_count = 0
        if episode:
            if review_valid:
                consensus = self.review_ledger.consensus(episode)
                consensus_accepted = bool(consensus.accepted)
                consensus_reason = str(consensus.reason)
                consensus_reference = str(consensus.consensus_reference)
                consensus_semantic_digest = str(consensus.semantic_digest)
                reviewer_count = len(tuple(consensus.reviewer_ids))
                organization_count = len(tuple(consensus.organization_ids))
            else:
                consensus_reason = "episode_expert_review_custody_invalid"

        payload: dict[str, Any] = {
            "schema": "musitu.forge.review_authority_status.v1",
            "protocol_digest": self.required_protocol_digest,
            "expert_review_authority_configured": True,
            "credential_custody_valid": credential_valid,
            "credential_custody_problem_count": len(credential_problems),
            "active_credential_record_count": len(credentials),
            "active_credential_digest": (
                str(self.credential_store.active_digest)
                if credential_valid
                else ""
            ),
            "review_custody_valid": review_valid,
            "review_custody_problem_count": len(review_problems),
            "episode_id": episode,
            "episode_consensus_accepted": consensus_accepted,
            "episode_consensus_reason": consensus_reason,
            "episode_consensus_reference": consensus_reference,
            "episode_consensus_semantic_digest": consensus_semantic_digest,
            "episode_reviewer_count": reviewer_count,
            "episode_organization_count": organization_count,
            "checked_at": _now(),
        }
        return {**payload, "status_sha256": sha256_json(payload)}


def unconfigured_review_status(*, required_protocol_digest: str) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": "musitu.forge.review_authority_status.v1",
        "protocol_digest": required_protocol_digest,
        "expert_review_authority_configured": False,
        "credential_custody_valid": False,
        "credential_custody_problem_count": 0,
        "active_credential_record_count": 0,
        "active_credential_digest": "",
        "review_custody_valid": False,
        "review_custody_problem_count": 0,
        "episode_id": "",
        "episode_consensus_accepted": False,
        "episode_consensus_reason": "expert_review_authority_not_configured",
        "episode_consensus_reference": "",
        "episode_consensus_semantic_digest": "",
        "episode_reviewer_count": 0,
        "episode_organization_count": 0,
        "checked_at": _now(),
    }
    return {**payload, "status_sha256": sha256_json(payload)}
