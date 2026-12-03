import 'dart:convert';

import 'package:crypto/crypto.dart' as digest;
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:musitu_forge_client/domain/field_custody_contract.dart';
import 'package:musitu_forge_client/network/custody_api.dart';
import 'package:musitu_forge_client/network/review_status_api.dart';

void main() {
  Map<String, Object?> finalize(Map<String, Object?> unsigned) => {
        ...unsigned,
        'status_sha256': digest.sha256
            .convert(utf8.encode(canonicalJson(unsigned)))
            .toString(),
      };

  Map<String, Object?> unconfigured() => finalize({
        'schema': 'musitu.forge.review_authority_status.v1',
        'protocol_digest': ForgeFieldProtocol.digest,
        'expert_review_authority_configured': false,
        'credential_custody_valid': false,
        'credential_custody_problem_count': 0,
        'active_credential_record_count': 0,
        'active_credential_digest': '',
        'review_custody_valid': false,
        'review_custody_problem_count': 0,
        'episode_id': '',
        'episode_consensus_accepted': false,
        'episode_consensus_reason': 'expert_review_authority_not_configured',
        'episode_consensus_reference': '',
        'episode_consensus_semantic_digest': '',
        'episode_reviewer_count': 0,
        'episode_organization_count': 0,
        'checked_at': DateTime.now()
            .toUtc()
            .subtract(const Duration(seconds: 2))
            .toIso8601String(),
      });

  Map<String, Object?> acceptedConsensus() => finalize({
        'schema': 'musitu.forge.review_authority_status.v1',
        'protocol_digest': ForgeFieldProtocol.digest,
        'expert_review_authority_configured': true,
        'credential_custody_valid': true,
        'credential_custody_problem_count': 0,
        'active_credential_record_count': 2,
        'active_credential_digest': List<String>.filled(64, 'a').join(),
        'review_custody_valid': true,
        'review_custody_problem_count': 0,
        'episode_id': 'episode-1',
        'episode_consensus_accepted': true,
        'episode_consensus_reason': 'accepted',
        'episode_consensus_reference': List<String>.filled(64, 'b').join(),
        'episode_consensus_semantic_digest': List<String>.filled(64, 'c').join(),
        'episode_reviewer_count': 2,
        'episode_organization_count': 2,
        'checked_at': DateTime.now()
            .toUtc()
            .subtract(const Duration(seconds: 2))
            .toIso8601String(),
      });

  test('signed unconfigured status verifies without inventing expert authority', () async {
    final algorithm = Ed25519();
    final keyPair = await algorithm.newKeyPair();
    final publicKey = await keyPair.extractPublicKey();
    final verifier = SignedPayloadVerifier(
      expectedKeyId: 'receipt-authority-1',
      publicKeyBase64: base64Encode(publicKey.bytes),
    );
    final payload = unconfigured();
    final signature = await algorithm.sign(
      utf8.encode(canonicalJson(payload)),
      keyPair: keyPair,
    );

    await verifier.verify(
      payload: payload,
      signature: {
        'algorithm': 'Ed25519',
        'key_id': 'receipt-authority-1',
        'value_base64': base64Encode(signature.bytes),
      },
    );
    final status = VerifiedReviewAuthorityStatus.fromJson(payload);
    expect(status.configured, isFalse);
    expect(status.activeCredentialRecordCount, 0);
    expect(status.episodeConsensusAccepted, isFalse);
    expect(status.custodyHealthy, isFalse);
  });

  test('accepted consensus requires valid custody and cross-organization counts', () {
    final status = VerifiedReviewAuthorityStatus.fromJson(acceptedConsensus());
    expect(status.configured, isTrue);
    expect(status.custodyHealthy, isTrue);
    expect(status.episodeConsensusAccepted, isTrue);
    expect(status.episodeReviewerCount, greaterThanOrEqualTo(2));
    expect(status.episodeOrganizationCount, greaterThanOrEqualTo(2));
  });

  test('self digest rejects unsigned-field tampering', () {
    final payload = acceptedConsensus();
    final tampered = <String, Object?>{
      ...payload,
      'episode_organization_count': 1,
    };
    expect(
      () => VerifiedReviewAuthorityStatus.fromJson(tampered),
      throwsFormatException,
    );
  });

  test('unconfigured status cannot smuggle credential or consensus claims', () {
    final unsigned = <String, Object?>{
      ...unconfigured(),
      'active_credential_record_count': 1,
      'active_credential_digest': List<String>.filled(64, 'd').join(),
    }..remove('status_sha256');
    final payload = finalize(unsigned);
    expect(
      () => VerifiedReviewAuthorityStatus.fromJson(payload),
      throwsFormatException,
    );
  });

  test('accepted consensus cannot collapse below two independent organizations', () {
    final unsigned = <String, Object?>{
      ...acceptedConsensus(),
      'episode_organization_count': 1,
    }..remove('status_sha256');
    final payload = finalize(unsigned);
    expect(
      () => VerifiedReviewAuthorityStatus.fromJson(payload),
      throwsFormatException,
    );
  });
}
