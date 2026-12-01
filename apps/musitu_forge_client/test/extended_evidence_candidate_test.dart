import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:musitu_forge_client/domain/extended_evidence_candidate.dart';
import 'package:musitu_forge_client/domain/field_custody_contract.dart';
import 'package:musitu_forge_client/domain/video_sequence_plan.dart';

void main() {
  final assignment = CaptureAssignment(
    assignmentId: 'assignment-1',
    organizationId: 'org-1',
    technicianId: 'tech-1',
    siteId: 'site-1',
    equipmentInstanceId: 'equipment-1',
    manufacturer: 'Victron',
    model: 'Quattro-48-5000',
    protocolDigest: ForgeFieldProtocol.digest,
    assignedAt: '2026-09-12T08:00:00Z',
  );

  test('image privacy review must bind to the exact queued bytes', () {
    final bytes = Uint8List.fromList(utf8.encode('sanitized-image'));
    final assetSha = sha256.convert(bytes).toString();
    final candidate = ExtendedEvidenceCandidate(
      evidenceId: 'image-1',
      assignment: assignment,
      assetSha256: assetSha,
      byteLength: bytes.length,
      originalName: 'sanitized.jpg',
      mediaKind: 'image',
      phase: 'healthy',
      view: 'full_equipment',
      capturedAt: '2026-09-12T08:01:00Z',
      permissionConfirmed: true,
      safetyConfirmed: true,
      privacyReview: {
        'schema': 'musitu.forge.client_privacy_review.v1',
        'status': 'APPROVED',
        'reviewed_at': '2026-09-12T08:01:01Z',
        'human_review_confirmed': true,
        'metadata_reencoded': true,
        'sanitized_sha256': assetSha,
      },
    );

    expect(candidate.validate, returnsNormally);
    expect(candidate.envelopeSha256(), hasLength(64));

    final tampered = ExtendedEvidenceCandidate(
      evidenceId: 'image-2',
      assignment: assignment,
      assetSha256: assetSha,
      byteLength: bytes.length,
      originalName: 'sanitized.jpg',
      mediaKind: 'image',
      phase: 'healthy',
      view: 'full_equipment',
      capturedAt: '2026-09-12T08:01:00Z',
      permissionConfirmed: true,
      safetyConfirmed: true,
      privacyReview: {
        'schema': 'musitu.forge.client_privacy_review.v1',
        'status': 'APPROVED',
        'reviewed_at': '2026-09-12T08:01:01Z',
        'human_review_confirmed': true,
        'metadata_reencoded': true,
        'sanitized_sha256': List.filled(64, 'a').join(),
      },
    );
    expect(tampered.validate, throwsFormatException);
  });

  test('fault source video carries deterministic V9 frame derivation plan', () {
    final requirement = ForgeFieldProtocol.requirements.firstWhere(
      (item) => item.id == 'fault-video',
    );
    final plan = VideoSequencePlan.forRequirement(requirement);
    expect(plan.payload['required_frame_count'], 4);
    expect(plan.payload['minimum_duration_seconds'], 10.0);
    expect(plan.payload['derivation_status'], 'SERVER_DERIVATION_REQUIRED');
    expect(plan.sha256Digest, hasLength(64));

    final bytes = Uint8List.fromList(utf8.encode('raw-video-source'));
    final candidate = ExtendedEvidenceCandidate(
      evidenceId: 'video-1',
      assignment: assignment,
      assetSha256: sha256.convert(bytes).toString(),
      byteLength: bytes.length,
      originalName: 'fault.mp4',
      mediaKind: 'video',
      phase: requirement.phase,
      view: requirement.view,
      capturedAt: '2026-09-12T08:02:00Z',
      permissionConfirmed: true,
      safetyConfirmed: true,
      privacyReview: const {
        'schema': 'musitu.forge.client_privacy_review.v1',
        'status': 'APPROVED',
        'reviewed_at': '2026-09-12T08:02:01Z',
        'human_review_confirmed': true,
        'review_method': 'HUMAN_FULL_CLIP_CONFIRMATION',
        'reviewer_asserted_no_sensitive_content': true,
      },
      sequencePlan: plan.payload,
    );

    expect(candidate.validate, returnsNormally);
    final payload = candidate.canonicalPayload();
    expect(payload['video_sequence_plan'], isNotNull);
  });
}
