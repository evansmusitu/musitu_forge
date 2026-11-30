import 'dart:convert';

import 'package:crypto/crypto.dart' as digest;
import 'package:http/http.dart' as http;

import '../domain/field_custody_contract.dart';
import '../security/device_secrets.dart';
import 'custody_api.dart';

class ReviewStatusApi {
  ReviewStatusApi({
    required this.config,
    required DeviceSecrets secrets,
    http.Client? client,
  })  : _secrets = secrets,
        _client = client ?? http.Client(),
        _verifier = SignedPayloadVerifier(
          expectedKeyId: config.receiptAuthorityKeyId,
          publicKeyBase64: config.receiptAuthorityPublicKeyBase64,
        );

  final ForgeApiConfig config;
  final DeviceSecrets _secrets;
  final http.Client _client;
  final SignedPayloadVerifier _verifier;

  void close() => _client.close();

  Future<VerifiedReviewAuthorityStatus> fetch({String episodeId = ''}) async {
    final episode = episodeId.trim();
    if (episode.isNotEmpty &&
        !RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$').hasMatch(episode)) {
      throw const FormatException('episode_id_invalid');
    }
    final uri = config.baseUri.resolve('/v1/field/review-status').replace(
      queryParameters: episode.isEmpty ? null : {'episode_id': episode},
    );
    final token = await _secrets.requireAccessToken();
    final response = await _client.get(
      uri,
      headers: {
        'Authorization': 'Bearer $token',
        'Accept': 'application/json',
        'X-MUSITU-Client-Protocol': ForgeFieldProtocol.digest,
      },
    );
    if (response.statusCode != 200) {
      throw ForgeApiException(
        statusCode: response.statusCode,
        body: response.body,
      );
    }
    final decoded = jsonDecode(response.body);
    final envelope = _map(decoded, 'review_status_response_invalid');
    if (envelope['schema'] != 'musitu.forge.signed_review_authority_status.v1') {
      throw const FormatException('review_status_envelope_schema_invalid');
    }
    final payload = _map(envelope['payload'], 'review_status_payload_invalid');
    final signature = _map(
      envelope['signature'],
      'review_status_signature_invalid',
    );
    await _verifier.verify(payload: payload, signature: signature);
    return VerifiedReviewAuthorityStatus.fromJson(payload);
  }
}

class VerifiedReviewAuthorityStatus {
  const VerifiedReviewAuthorityStatus({
    required this.protocolDigest,
    required this.configured,
    required this.credentialCustodyValid,
    required this.credentialCustodyProblemCount,
    required this.activeCredentialRecordCount,
    required this.activeCredentialDigest,
    required this.reviewCustodyValid,
    required this.reviewCustodyProblemCount,
    required this.episodeId,
    required this.episodeConsensusAccepted,
    required this.episodeConsensusReason,
    required this.episodeConsensusReference,
    required this.episodeConsensusSemanticDigest,
    required this.episodeReviewerCount,
    required this.episodeOrganizationCount,
    required this.checkedAt,
    required this.statusSha256,
  });

  factory VerifiedReviewAuthorityStatus.fromJson(Map<String, Object?> json) {
    if (json['schema'] != 'musitu.forge.review_authority_status.v1') {
      throw const FormatException('review_status_schema_invalid');
    }
    final protocolDigest = (json['protocol_digest'] ?? '').toString();
    if (protocolDigest != ForgeFieldProtocol.digest) {
      throw const FormatException('review_status_protocol_mismatch');
    }
    final configured = _bool(
      json['expert_review_authority_configured'],
      'review_status_configured_invalid',
    );
    final credentialValid = _bool(
      json['credential_custody_valid'],
      'credential_custody_valid_invalid',
    );
    final reviewValid = _bool(
      json['review_custody_valid'],
      'review_custody_valid_invalid',
    );
    final credentialProblems = _int(json['credential_custody_problem_count']);
    final activeCount = _int(json['active_credential_record_count']);
    final reviewProblems = _int(json['review_custody_problem_count']);
    final reviewerCount = _int(json['episode_reviewer_count']);
    final organizationCount = _int(json['episode_organization_count']);
    if ([
      credentialProblems,
      activeCount,
      reviewProblems,
      reviewerCount,
      organizationCount,
    ].any((value) => value < 0)) {
      throw const FormatException('review_status_count_invalid');
    }

    final activeDigest = (json['active_credential_digest'] ?? '').toString();
    final episodeId = (json['episode_id'] ?? '').toString();
    final accepted = _bool(
      json['episode_consensus_accepted'],
      'episode_consensus_accepted_invalid',
    );
    final reason = (json['episode_consensus_reason'] ?? '').toString();
    final reference = (json['episode_consensus_reference'] ?? '').toString();
    final semanticDigest =
        (json['episode_consensus_semantic_digest'] ?? '').toString();

    if (!configured) {
      if (credentialValid ||
          reviewValid ||
          activeCount != 0 ||
          activeDigest.isNotEmpty ||
          accepted ||
          reviewerCount != 0 ||
          organizationCount != 0 ||
          episodeId.isNotEmpty ||
          reference.isNotEmpty ||
          semanticDigest.isNotEmpty) {
        throw const FormatException('unconfigured_review_status_claims_authority');
      }
    } else {
      if (credentialValid && !_isSha256(activeDigest)) {
        throw const FormatException('active_credential_digest_invalid');
      }
      if (credentialValid && credentialProblems != 0) {
        throw const FormatException('credential_custody_problem_count_mismatch');
      }
      if (reviewValid && reviewProblems != 0) {
        throw const FormatException('review_custody_problem_count_mismatch');
      }
      if (accepted) {
        if (!credentialValid ||
            !reviewValid ||
            episodeId.isEmpty ||
            reviewerCount < 2 ||
            organizationCount < 2 ||
            !_isSha256(reference) ||
            !_isSha256(semanticDigest)) {
          throw const FormatException('episode_consensus_binding_invalid');
        }
      }
    }

    final checkedAtRaw = (json['checked_at'] ?? '').toString();
    final checkedAt = DateTime.tryParse(checkedAtRaw);
    if (checkedAt == null ||
        !checkedAtRaw.contains(RegExp(r'(Z|[+-]\d\d:\d\d)$'))) {
      throw const FormatException('review_status_checked_at_invalid');
    }
    if (checkedAt.toUtc().isAfter(
          DateTime.now().toUtc().add(const Duration(minutes: 5)),
        )) {
      throw const FormatException('review_status_checked_at_future_skew_invalid');
    }

    final statusSha = (json['status_sha256'] ?? '').toString();
    if (!_isSha256(statusSha)) {
      throw const FormatException('review_status_sha256_invalid');
    }
    final unsigned = Map<String, Object?>.from(json)..remove('status_sha256');
    final actualStatusSha = digest.sha256
        .convert(utf8.encode(canonicalJson(unsigned)))
        .toString();
    if (actualStatusSha != statusSha) {
      throw const FormatException('review_status_digest_mismatch');
    }

    return VerifiedReviewAuthorityStatus(
      protocolDigest: protocolDigest,
      configured: configured,
      credentialCustodyValid: credentialValid,
      credentialCustodyProblemCount: credentialProblems,
      activeCredentialRecordCount: activeCount,
      activeCredentialDigest: activeDigest,
      reviewCustodyValid: reviewValid,
      reviewCustodyProblemCount: reviewProblems,
      episodeId: episodeId,
      episodeConsensusAccepted: accepted,
      episodeConsensusReason: reason,
      episodeConsensusReference: reference,
      episodeConsensusSemanticDigest: semanticDigest,
      episodeReviewerCount: reviewerCount,
      episodeOrganizationCount: organizationCount,
      checkedAt: checkedAt.toUtc(),
      statusSha256: statusSha,
    );
  }

  final String protocolDigest;
  final bool configured;
  final bool credentialCustodyValid;
  final int credentialCustodyProblemCount;
  final int activeCredentialRecordCount;
  final String activeCredentialDigest;
  final bool reviewCustodyValid;
  final int reviewCustodyProblemCount;
  final String episodeId;
  final bool episodeConsensusAccepted;
  final String episodeConsensusReason;
  final String episodeConsensusReference;
  final String episodeConsensusSemanticDigest;
  final int episodeReviewerCount;
  final int episodeOrganizationCount;
  final DateTime checkedAt;
  final String statusSha256;

  bool get custodyHealthy =>
      configured && credentialCustodyValid && reviewCustodyValid;
}

Map<String, Object?> _map(Object? value, String error) {
  if (value is! Map) throw FormatException(error);
  return value.map((key, item) => MapEntry(key.toString(), item));
}

bool _bool(Object? value, String error) {
  if (value is bool) return value;
  throw FormatException(error);
}

int _int(Object? value) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  return int.parse(value.toString());
}

bool _isSha256(String value) => RegExp(r'^[a-f0-9]{64}$').hasMatch(value);
