import 'dart:convert';

import 'package:crypto/crypto.dart' as digest;
import 'package:flutter_test/flutter_test.dart';

import 'package:musitu_forge_client/network/custody_api.dart';
import 'package:musitu_forge_client/network/field_episode_api.dart';

void main() {
  Map<String, Object?> withAdmissionDigest(Map<String, Object?> unsigned) => {
        ...unsigned,
        'admission_sha256': digest.sha256
            .convert(utf8.encode(canonicalJson(unsigned)))
            .toString(),
      };

  test('still image admission is evaluation-only and self-bound', () {
    final sha = List<String>.filled(64, 'a').join();
    final payload = withAdmissionDigest({
      'schema': 'musitu.forge.field_dataset_admission.v1',
      'status': 'ADMITTED_EXTERNAL_PROBE',
      'evidence_id': 'evidence-1',
      'asset_id': 'evidence-1',
      'source_sha256': sha,
      'split': 'external_probe',
      'dataset_id': 'dataset-1',
      'dataset_version': 'admission-00000001',
      'field_dataset_manifest_digest': sha,
      'organization_id': 'org-1',
      'agreement_sha256': sha,
      'rights_template_version': 'v1',
      'evaluation_permission': true,
      'training_permission_recorded': true,
      'training_admitted': false,
      'server_custody_receipt_id': 'receipt-1',
      'admitted_at': DateTime.now().toUtc().toIso8601String(),
    });
    final result = FieldDatasetAdmissionResult.fromJson(payload);
    expect(result.sourceEvidenceId, 'evidence-1');
    expect(result.assetIds, ['evidence-1']);
    expect(result.videoDerived, isFalse);
  });

  test('derived video admission refuses raw video and training promotion', () {
    final sha = List<String>.filled(64, 'b').join();
    final payload = withAdmissionDigest({
      'schema': 'musitu.forge.derived_field_dataset_admission.v1',
      'status': 'ADMITTED_DERIVED_VIDEO_FRAMES_EXTERNAL_PROBE',
      'source_evidence_id': 'video-1',
      'source_asset_sha256': sha,
      'derived_frames_manifest_sha256': sha,
      'frame_asset_ids': ['video-1:frame:001', 'video-1:frame:002'],
      'derived_frame_count': 2,
      'split': 'external_probe',
      'raw_video_admitted': false,
      'dataset_id': 'dataset-1',
      'dataset_version': 'admission-00000002',
      'field_dataset_manifest_digest': sha,
      'organization_id': 'org-1',
      'agreement_sha256': sha,
      'rights_template_version': 'v1',
      'evaluation_permission': true,
      'training_permission_recorded': false,
      'training_admitted': false,
      'server_custody_receipt_id': 'receipt-1',
      'admitted_at': DateTime.now().toUtc().toIso8601String(),
    });
    final result = FieldDatasetAdmissionResult.fromJson(payload);
    expect(result.videoDerived, isTrue);
    expect(result.assetIds.length, 2);

    final rawVideo = <String, Object?>{...payload, 'raw_video_admitted': true}
      ..remove('admission_sha256');
    expect(
      () => FieldDatasetAdmissionResult.fromJson(withAdmissionDigest(rawVideo)),
      throwsFormatException,
    );

    final training = <String, Object?>{...payload, 'training_admitted': true}
      ..remove('admission_sha256');
    expect(
      () => FieldDatasetAdmissionResult.fromJson(withAdmissionDigest(training)),
      throwsFormatException,
    );
  });

  test('admission self digest rejects tampering', () {
    final sha = List<String>.filled(64, 'c').join();
    final payload = withAdmissionDigest({
      'schema': 'musitu.forge.field_dataset_admission.v1',
      'status': 'ADMITTED_EXTERNAL_PROBE',
      'evidence_id': 'evidence-2',
      'asset_id': 'evidence-2',
      'split': 'external_probe',
      'field_dataset_manifest_digest': sha,
      'evaluation_permission': true,
      'training_admitted': false,
    });
    final tampered = <String, Object?>{...payload, 'asset_id': 'different'};
    expect(
      () => FieldDatasetAdmissionResult.fromJson(tampered),
      throwsFormatException,
    );
  });

  test('fault request never carries caller-supplied verification duration', () {
    const request = FaultEpisodeSubmissionRequest(
      episodeId: 'episode-1',
      expectedPriorRevision: 0,
      healthyAssetIds: ['healthy-1'],
      faultAssetIds: ['fault-1'],
      interventionAssetIds: ['intervention-1'],
      postRepairAssetIds: ['post-1'],
      verificationAssetIds: ['verify-1'],
      faultState: 'fault state',
      rootCause: 'root cause',
      repairActions: ['repair action'],
      outcome: 'resolved',
      recurrenceObserved: false,
    );
    final json = request.toJson();
    expect(json.containsKey('verification_seconds'), isFalse);
    final outcome = json['outcome']! as Map<String, Object?>;
    expect(outcome.containsKey('verification_seconds'), isFalse);
  });

  test('resolved outcome cannot claim recurrence', () {
    const request = FaultEpisodeSubmissionRequest(
      episodeId: 'episode-2',
      expectedPriorRevision: 0,
      healthyAssetIds: ['healthy-1'],
      faultAssetIds: ['fault-1'],
      interventionAssetIds: ['intervention-1'],
      postRepairAssetIds: ['post-1'],
      verificationAssetIds: ['verify-1'],
      faultState: 'fault state',
      rootCause: 'root cause',
      repairActions: ['repair action'],
      outcome: 'resolved',
      recurrenceObserved: true,
    );
    expect(request.validate, throwsFormatException);
  });

  test('fault result cannot smuggle external consensus or evaluation', () {
    final sha = List<String>.filled(64, 'd').join();
    final base = <String, Object?>{
      'schema': 'musitu.forge.fault_episode_submission_result.v1',
      'status': 'RECORDED',
      'episode_id': 'episode-1',
      'revision': 1,
      'semantic_digest': sha,
      'ground_truth_digest': sha,
      'record_hash': sha,
      'field_dataset_manifest_digest': sha,
      'verification_seconds_derived': 30.0,
      'sequence_ids': ['video-fault', 'video-verify'],
      'expert_consensus_attached': false,
      'real_external_evaluation_receipt_attached': false,
      'recorded_at': DateTime.now().toUtc().toIso8601String(),
    };
    final result = FaultEpisodeSubmissionResult.fromJson(base);
    expect(result.revision, 1);
    expect(result.verificationSecondsDerived, 30.0);

    expect(
      () => FaultEpisodeSubmissionResult.fromJson({
        ...base,
        'expert_consensus_attached': true,
      }),
      throwsFormatException,
    );
    expect(
      () => FaultEpisodeSubmissionResult.fromJson({
        ...base,
        'real_external_evaluation_receipt_attached': true,
      }),
      throwsFormatException,
    );
  });
}
