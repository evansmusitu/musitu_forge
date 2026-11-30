import 'dart:convert';

import 'package:crypto/crypto.dart' as digest;
import 'package:http/http.dart' as http;

import '../domain/field_custody_contract.dart';
import '../security/device_secrets.dart';
import 'custody_api.dart';

class FieldEpisodeApi {
  FieldEpisodeApi({
    required this.config,
    required DeviceSecrets secrets,
    http.Client? client,
  })  : _secrets = secrets,
        _client = client ?? http.Client(),
        _receiptVerifier = SignedPayloadVerifier(
          expectedKeyId: config.receiptAuthorityKeyId,
          publicKeyBase64: config.receiptAuthorityPublicKeyBase64,
        );

  final ForgeApiConfig config;
  final DeviceSecrets _secrets;
  final http.Client _client;
  final SignedPayloadVerifier _receiptVerifier;

  void close() => _client.close();

  Future<FieldDatasetAdmissionResult> admitEvidence(String evidenceId) async {
    final evidence = evidenceId.trim();
    if (evidence.isEmpty) {
      throw const FormatException('evidence_id_required');
    }
    final payload = await _postSigned(
      path: '/v1/field/dataset/admit',
      envelopeSchema: 'musitu.forge.signed_field_dataset_admission.v1',
      request: {
        'schema': 'musitu.forge.field_dataset_admission_request.v1',
        'evidence_id': evidence,
      },
    );
    final result = FieldDatasetAdmissionResult.fromJson(payload);
    if (result.sourceEvidenceId != evidence) {
      throw const FormatException('field_dataset_admission_evidence_binding_mismatch');
    }
    return result;
  }

  Future<FaultEpisodeSubmissionResult> submitFaultEpisode(
    FaultEpisodeSubmissionRequest request,
  ) async {
    request.validate();
    final payload = await _postSigned(
      path: '/v1/field/fault-episodes',
      envelopeSchema: 'musitu.forge.signed_fault_episode_submission.v1',
      request: request.toJson(),
    );
    final result = FaultEpisodeSubmissionResult.fromJson(payload);
    if (result.episodeId != request.episodeId) {
      throw const FormatException('fault_episode_result_id_binding_mismatch');
    }
    if (result.revision != request.expectedPriorRevision + 1) {
      throw const FormatException('fault_episode_result_revision_mismatch');
    }
    return result;
  }

  Future<Map<String, Object?>> _postSigned({
    required String path,
    required String envelopeSchema,
    required Map<String, Object?> request,
  }) async {
    final response = await _client.post(
      config.baseUri.resolve(path),
      headers: await _headers(jsonBody: true),
      body: jsonEncode(request),
    );
    if (response.statusCode != 201) {
      throw ForgeApiException(
        statusCode: response.statusCode,
        body: response.body,
      );
    }
    final decoded = jsonDecode(response.body);
    final envelope = _map(decoded, 'signed_field_operation_invalid');
    if (envelope['schema'] != envelopeSchema) {
      throw const FormatException('signed_field_operation_schema_invalid');
    }
    final payload = _map(
      envelope['payload'],
      'signed_field_operation_payload_invalid',
    );
    final signature = _map(
      envelope['signature'],
      'signed_field_operation_signature_invalid',
    );
    await _receiptVerifier.verify(payload: payload, signature: signature);
    return payload;
  }

  Future<Map<String, String>> _headers({bool jsonBody = false}) async {
    final token = await _secrets.requireAccessToken();
    return {
      'Authorization': 'Bearer $token',
      'Accept': 'application/json',
      if (jsonBody) 'Content-Type': 'application/json',
      'X-MUSITU-Client-Protocol': ForgeFieldProtocol.digest,
    };
  }
}

class FieldDatasetAdmissionResult {
  const FieldDatasetAdmissionResult({
    required this.sourceEvidenceId,
    required this.assetIds,
    required this.datasetManifestDigest,
    required this.admissionSha256,
    required this.videoDerived,
  });

  factory FieldDatasetAdmissionResult.fromJson(Map<String, Object?> json) {
    final schema = (json['schema'] ?? '').toString();
    final split = (json['split'] ?? '').toString();
    if (split != 'external_probe' || json['training_admitted'] != false) {
      throw const FormatException('field_dataset_admission_split_invalid');
    }
    if (json['evaluation_permission'] != true) {
      throw const FormatException('field_dataset_evaluation_permission_missing');
    }

    late final String evidenceId;
    late final List<String> assetIds;
    late final bool videoDerived;
    if (schema == 'musitu.forge.field_dataset_admission.v1') {
      if (json['status'] != 'ADMITTED_EXTERNAL_PROBE') {
        throw const FormatException('field_dataset_image_admission_status_invalid');
      }
      evidenceId = (json['evidence_id'] ?? '').toString();
      final assetId = (json['asset_id'] ?? '').toString();
      if (assetId.isEmpty || assetId != evidenceId) {
        throw const FormatException('field_dataset_image_asset_binding_invalid');
      }
      assetIds = [assetId];
      videoDerived = false;
    } else if (schema == 'musitu.forge.derived_field_dataset_admission.v1') {
      if (json['status'] != 'ADMITTED_DERIVED_VIDEO_FRAMES_EXTERNAL_PROBE' ||
          json['raw_video_admitted'] != false) {
        throw const FormatException('field_dataset_video_admission_status_invalid');
      }
      evidenceId = (json['source_evidence_id'] ?? '').toString();
      final raw = json['frame_asset_ids'];
      if (raw is! List || raw.isEmpty) {
        throw const FormatException('derived_frame_asset_ids_required');
      }
      assetIds = raw.map((value) => value.toString()).toList(growable: false);
      if (assetIds.any((value) => value.isEmpty) ||
          assetIds.toSet().length != assetIds.length) {
        throw const FormatException('derived_frame_asset_ids_invalid');
      }
      final count = _int(json['derived_frame_count']);
      if (count != assetIds.length) {
        throw const FormatException('derived_frame_count_binding_mismatch');
      }
      videoDerived = true;
    } else {
      throw const FormatException('field_dataset_admission_schema_invalid');
    }

    if (evidenceId.isEmpty) {
      throw const FormatException('field_dataset_admission_evidence_id_required');
    }
    final manifestDigest =
        (json['field_dataset_manifest_digest'] ?? '').toString();
    final admissionSha = (json['admission_sha256'] ?? '').toString();
    _requireSha256(manifestDigest, 'field_dataset_manifest_digest_invalid');
    _requireSha256(admissionSha, 'field_dataset_admission_sha256_invalid');
    final unsigned = Map<String, Object?>.from(json)..remove('admission_sha256');
    final actual = digest.sha256
        .convert(utf8.encode(canonicalJson(unsigned)))
        .toString();
    if (actual != admissionSha) {
      throw const FormatException('field_dataset_admission_digest_mismatch');
    }

    return FieldDatasetAdmissionResult(
      sourceEvidenceId: evidenceId,
      assetIds: List.unmodifiable(assetIds),
      datasetManifestDigest: manifestDigest,
      admissionSha256: admissionSha,
      videoDerived: videoDerived,
    );
  }

  final String sourceEvidenceId;
  final List<String> assetIds;
  final String datasetManifestDigest;
  final String admissionSha256;
  final bool videoDerived;
}

class FaultEpisodeSubmissionRequest {
  const FaultEpisodeSubmissionRequest({
    required this.episodeId,
    required this.expectedPriorRevision,
    required this.healthyAssetIds,
    required this.faultAssetIds,
    required this.interventionAssetIds,
    required this.postRepairAssetIds,
    required this.verificationAssetIds,
    required this.faultState,
    required this.rootCause,
    required this.repairActions,
    required this.outcome,
    required this.recurrenceObserved,
    this.measurements = const {},
    this.notes = '',
  });

  final String episodeId;
  final int expectedPriorRevision;
  final List<String> healthyAssetIds;
  final List<String> faultAssetIds;
  final List<String> interventionAssetIds;
  final List<String> postRepairAssetIds;
  final List<String> verificationAssetIds;
  final String faultState;
  final String rootCause;
  final List<String> repairActions;
  final String outcome;
  final bool recurrenceObserved;
  final Map<String, Object?> measurements;
  final String notes;

  void validate() {
    if (!RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,179}$').hasMatch(episodeId)) {
      throw const FormatException('fault_episode_id_invalid');
    }
    if (expectedPriorRevision < 0) {
      throw const FormatException('fault_episode_revision_invalid');
    }
    for (final entry in <String, List<String>>{
      'healthy': healthyAssetIds,
      'fault': faultAssetIds,
      'intervention': interventionAssetIds,
      'post_repair': postRepairAssetIds,
      'verification': verificationAssetIds,
    }.entries) {
      if (entry.value.isEmpty ||
          entry.value.any((value) => value.trim().isEmpty) ||
          entry.value.toSet().length != entry.value.length) {
        throw FormatException('fault_episode_${entry.key}_asset_ids_invalid');
      }
    }
    final all = <String>[
      ...healthyAssetIds,
      ...faultAssetIds,
      ...interventionAssetIds,
      ...postRepairAssetIds,
      ...verificationAssetIds,
    ];
    if (all.toSet().length != all.length) {
      throw const FormatException('fault_episode_asset_reused_across_phases');
    }
    if (faultState.trim().isEmpty || rootCause.trim().isEmpty) {
      throw const FormatException('fault_episode_ground_truth_required');
    }
    if (repairActions.isEmpty || repairActions.any((value) => value.trim().isEmpty)) {
      throw const FormatException('fault_episode_repair_actions_required');
    }
    if (!const {'resolved', 'not_resolved', 'escalated'}.contains(outcome)) {
      throw const FormatException('fault_episode_outcome_invalid');
    }
    if (outcome == 'resolved' && recurrenceObserved) {
      throw const FormatException('resolved_outcome_cannot_have_recurrence');
    }
    if (notes.length > 4000) {
      throw const FormatException('fault_episode_notes_too_long');
    }
  }

  Map<String, Object?> toJson() {
    validate();
    return {
      'schema': 'musitu.forge.fault_episode_submission.v1',
      'episode_id': episodeId,
      'expected_prior_revision': expectedPriorRevision,
      'healthy_asset_ids': healthyAssetIds,
      'fault_asset_ids': faultAssetIds,
      'intervention_asset_ids': interventionAssetIds,
      'post_repair_asset_ids': postRepairAssetIds,
      'verification_asset_ids': verificationAssetIds,
      'fault_state': faultState.trim(),
      'root_cause': rootCause.trim(),
      'repair_actions': repairActions.map((value) => value.trim()).toList(),
      'outcome': {
        'outcome': outcome,
        'recurrence_observed': recurrenceObserved,
        'measurements': measurements,
        'notes': notes,
      },
    };
  }
}

class FaultEpisodeSubmissionResult {
  const FaultEpisodeSubmissionResult({
    required this.episodeId,
    required this.revision,
    required this.semanticDigest,
    required this.groundTruthDigest,
    required this.recordHash,
    required this.fieldDatasetManifestDigest,
    required this.verificationSecondsDerived,
    required this.sequenceIds,
  });

  factory FaultEpisodeSubmissionResult.fromJson(Map<String, Object?> json) {
    if (json['schema'] != 'musitu.forge.fault_episode_submission_result.v1' ||
        json['status'] != 'RECORDED') {
      throw const FormatException('fault_episode_result_schema_or_status_invalid');
    }
    if (json['expert_consensus_attached'] != false ||
        json['real_external_evaluation_receipt_attached'] != false) {
      throw const FormatException('fault_episode_result_external_claim_invalid');
    }
    final semantic = (json['semantic_digest'] ?? '').toString();
    final groundTruth = (json['ground_truth_digest'] ?? '').toString();
    final record = (json['record_hash'] ?? '').toString();
    final dataset = (json['field_dataset_manifest_digest'] ?? '').toString();
    _requireSha256(semantic, 'fault_episode_semantic_digest_invalid');
    _requireSha256(groundTruth, 'fault_episode_ground_truth_digest_invalid');
    _requireSha256(record, 'fault_episode_record_hash_invalid');
    _requireSha256(dataset, 'fault_episode_dataset_digest_invalid');
    final revision = _int(json['revision']);
    if (revision <= 0) {
      throw const FormatException('fault_episode_result_revision_invalid');
    }
    final verification = _double(json['verification_seconds_derived']);
    if (!verification.isFinite || verification < 0) {
      throw const FormatException('fault_episode_verification_seconds_invalid');
    }
    final rawSequences = json['sequence_ids'];
    if (rawSequences is! List) {
      throw const FormatException('fault_episode_sequence_ids_invalid');
    }
    final sequences = rawSequences.map((value) => value.toString()).toList();
    if (sequences.any((value) => value.isEmpty) ||
        sequences.toSet().length != sequences.length) {
      throw const FormatException('fault_episode_sequence_ids_invalid');
    }
    final recordedAt = (json['recorded_at'] ?? '').toString();
    final timestamp = DateTime.tryParse(recordedAt);
    if (timestamp == null ||
        !recordedAt.contains(RegExp(r'(Z|[+-]\d\d:\d\d)$'))) {
      throw const FormatException('fault_episode_recorded_at_invalid');
    }
    return FaultEpisodeSubmissionResult(
      episodeId: (json['episode_id'] ?? '').toString(),
      revision: revision,
      semanticDigest: semantic,
      groundTruthDigest: groundTruth,
      recordHash: record,
      fieldDatasetManifestDigest: dataset,
      verificationSecondsDerived: verification,
      sequenceIds: List.unmodifiable(sequences),
    );
  }

  final String episodeId;
  final int revision;
  final String semanticDigest;
  final String groundTruthDigest;
  final String recordHash;
  final String fieldDatasetManifestDigest;
  final double verificationSecondsDerived;
  final List<String> sequenceIds;
}

Map<String, Object?> _map(Object? value, String error) {
  if (value is! Map) throw FormatException(error);
  return value.map((key, item) => MapEntry(key.toString(), item));
}

int _int(Object? value) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  return int.parse(value.toString());
}

double _double(Object? value) {
  if (value is double) return value;
  if (value is num) return value.toDouble();
  return double.parse(value.toString());
}

void _requireSha256(String value, String error) {
  if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(value)) {
    throw FormatException(error);
  }
}
