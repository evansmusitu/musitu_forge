from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from core.forge1.field_pilot import (
    EpisodeGroundTruthReview,
    ExpertCredential,
    ExpertCredentialCustodyStore,
    ExpertEpisodeReviewLedger,
)

from .review_projection import QualifiedReviewStatusProjection

PROTOCOL = "a" * 64


class ReviewProjectionTests(unittest.TestCase):
    def test_empty_valid_custody_does_not_invent_external_review_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            credentials = ExpertCredentialCustodyStore(root / "credentials")
            reviews = ExpertEpisodeReviewLedger(
                root / "reviews",
                credentials.to_network(),
                credential_custody=credentials,
            )
            projection = QualifiedReviewStatusProjection(
                credential_store=credentials,
                review_ledger=reviews,
                required_protocol_digest=PROTOCOL,
            )

            status = projection.status(episode_id="episode-1")
            self.assertTrue(status["expert_review_authority_configured"])
            self.assertTrue(status["credential_custody_valid"])
            self.assertTrue(status["review_custody_valid"])
            self.assertEqual(status["active_credential_record_count"], 0)
            self.assertFalse(status["episode_consensus_accepted"])
            self.assertEqual(
                status["episode_consensus_reason"],
                "no_episode_expert_reviews",
            )
            self.assertRegex(status["status_sha256"], r"^[0-9a-f]{64}$")

    def test_cross_organization_consensus_is_projected_from_exact_v9_custody(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            credentials = ExpertCredentialCustodyStore(root / "credentials")
            for reviewer_id, organization_id, fill in (
                ("reviewer-1", "expert-org-1", "1"),
                ("reviewer-2", "expert-org-2", "2"),
            ):
                credentials.register(
                    ExpertCredential(
                        reviewer_id=reviewer_id,
                        organization_id=organization_id,
                        qualification="synthetic-test-qualification",
                        domains=("solar",),
                        credential_reference=f"fixture:{reviewer_id}",
                        credential_verified=True,
                    ),
                    credential_document_sha256=fill * 64,
                    verified_by="synthetic-test-verifier",
                    verification_reference=f"fixture-verification:{reviewer_id}",
                )

            reviews = ExpertEpisodeReviewLedger(
                root / "reviews",
                credentials.to_network(),
                credential_custody=credentials,
            )
            for reviewer_id in ("reviewer-1", "reviewer-2"):
                reviews.submit(
                    EpisodeGroundTruthReview(
                        episode_id="episode-1",
                        reviewer_id=reviewer_id,
                        fault_state="synthetic-fault",
                        root_cause="synthetic-root-cause",
                        outcome="resolved",
                        repair_actions=("synthetic-repair",),
                    )
                )

            projection = QualifiedReviewStatusProjection(
                credential_store=credentials,
                review_ledger=reviews,
                required_protocol_digest=PROTOCOL,
            )
            status = projection.status(episode_id="episode-1")

            self.assertTrue(status["credential_custody_valid"])
            self.assertTrue(status["review_custody_valid"])
            self.assertEqual(status["active_credential_record_count"], 2)
            self.assertTrue(status["episode_consensus_accepted"])
            self.assertEqual(status["episode_reviewer_count"], 2)
            self.assertEqual(status["episode_organization_count"], 2)
            self.assertEqual(
                status["episode_consensus_reason"],
                "cross_organization_episode_consensus",
            )
            self.assertRegex(
                status["episode_consensus_reference"],
                r"^[0-9a-f]{64}$",
            )
            self.assertRegex(
                status["episode_consensus_semantic_digest"],
                r"^[0-9a-f]{64}$",
            )


if __name__ == "__main__":
    unittest.main()
