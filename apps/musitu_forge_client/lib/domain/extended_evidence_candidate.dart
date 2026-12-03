import 'dart:convert';

import 'package:crypto/crypto.dart';

import 'field_custody_contract.dart';

/// Evidence candidate that extends the qualified V9 local envelope without
/// weakening the original contract. Privacy review and sequence plans become
/// part of the deterministic envelope hash and therefore the encrypted
/// transfer manifest / signed server-custody boundary.
class ExtendedEvidenceCandidate extends LocalEvidenceCandidate {
  const ExtendedEvidenceCandidate({
    required super.evidenceId,
    required super.assignment,
    required super.assetSha256,
    required super.byteLength,
    required super.originalName,
    required super.mediaKind,
    required super.phase,
    required super.view,
    required super.capturedAt,
    required super.permissionConfirmed,
    required super.safetyConfirmed,
    super.qualifiedTechnicianConfirmed,
    super.deenergizedConfirmed,
    required this.privacyReview,
    this.sequencePlan,
  });

  final Map<String, Object?> privacyReview;
  final Map<String, Object?>? sequencePlan;

  @override
  void validate() {
    super.validate();
    _validatePrivacyReview(
      privacyReview,
      mediaKind: mediaKind,
      queuedAssetSha256: assetSha256,
    );
    final plan = sequencePlan;
    if (mediaKind == 'video') {
      if (plan == null) {
        throw const FormatException('video_sequence_plan_required');
      }
      _validateSequencePlan(plan, phase: phase, view: view);
    } else if (plan != null) {
      throw const FormatException('sequence_plan_only_allowed_for_video');
    }
  }

  @override
  Map<String, Object> canonicalPayload() {
    validate();
    return <String, Object>{
      ...super.canonicalPayload(),
      'privacy_review': privacyReview,
      if (sequencePlan != null) 'video_sequence_plan': sequencePlan!,
    };
  }

  @override
  String envelopeSha256() {
    final canonical = canonicalJson(canonicalPayload());
    return sha256.convert(utf8.encode(canonical)).toString();
  }
}

void _validatePrivacyReview(
  Map<String, Object?> review, {
  required String mediaKind,
  required String queuedAssetSha256,
}) {
  if (review['schema'] != 'musitu.forge.client_privacy_review.v1') {
    throw const FormatException('privacy_review_schema_invalid');
  }
  if (review['status'] != 'APPROVED') {
    throw const FormatException('privacy_review_not_approved');
  }
  if (review['human_review_confirmed'] != true) {
    throw const FormatException('privacy_human_review_required');
  }
  final reviewedAt = (review['reviewed_at'] ?? '').toString();
  final parsed = DateTime.tryParse(reviewedAt);
  if (parsed == null || !reviewedAt.contains(RegExp(r'(Z|[+-]\d\d:\d\d)$'))) {
    throw const FormatException('privacy_review_time_invalid');
  }
  if (mediaKind == 'image') {
    if (review['metadata_reencoded'] != true) {
      throw const FormatException('privacy_image_reencode_required');
    }
    final sanitized = (review['sanitized_sha256'] ?? '').toString();
    if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(sanitized)) {
      throw const FormatException('privacy_sanitized_sha256_invalid');
    }
    if (sanitized != queuedAssetSha256) {
      throw const FormatException('privacy_sanitized_asset_binding_mismatch');
    }
  } else if (mediaKind == 'video') {
    if (review['review_method'] != ForgeFieldProtocol.fullClipVideoReviewMethod ||
        review['reviewer_asserted_no_sensitive_content'] != true) {
      throw const FormatException('privacy_full_video_review_required');
    }
  }
}

void _validateSequencePlan(
  Map<String, Object?> plan, {
  required String phase,
  required String view,
}) {
  if (plan['schema'] != 'musitu.forge.video_sequence_plan.v1') {
    throw const FormatException('video_sequence_plan_schema_invalid');
  }
  if (plan['protocol_digest'] != ForgeFieldProtocol.digest ||
      plan['phase'] != phase ||
      plan['view'] != view) {
    throw const FormatException('video_sequence_plan_binding_mismatch');
  }
  if (plan['derivation_status'] != 'SERVER_DERIVATION_REQUIRED') {
    throw const FormatException('video_sequence_derivation_status_invalid');
  }
  final count = _int(plan['required_frame_count']);
  final minimum = _double(plan['minimum_duration_seconds']);
  final offsets = plan['sample_offsets_seconds'];
  if (count <= 0 || minimum <= 0 || offsets is! List || offsets.length != count) {
    throw const FormatException('video_sequence_geometry_invalid');
  }
  var previous = -1.0;
  for (final value in offsets) {
    final offset = _double(value);
    if (!offset.isFinite || offset <= previous || offset < 0 || offset >= minimum) {
      throw const FormatException('video_sequence_offset_invalid');
    }
    previous = offset;
  }
  final planSha = (plan['plan_sha256'] ?? '').toString();
  final withoutSha = Map<String, Object?>.from(plan)..remove('plan_sha256');
  final expected = sha256.convert(utf8.encode(canonicalJson(withoutSha))).toString();
  if (planSha != expected) {
    throw const FormatException('video_sequence_plan_sha256_mismatch');
  }
}

String canonicalJson(Object? value) {
  Object? normalize(Object? input) {
    if (input is Map) {
      final keys = input.keys.map((key) => key.toString()).toList()..sort();
      return <String, Object?>{
        for (final key in keys) key: normalize(input[key]),
      };
    }
    if (input is Iterable) return input.map(normalize).toList();
    return input;
  }

  return jsonEncode(normalize(value));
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
