import 'dart:convert';

import 'package:crypto/crypto.dart' as digest;
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:musitu_forge_client/network/custody_api.dart';

void main() {
  final assetSha = List<String>.filled(64, 'a').join();
  final envelopeSha = List<String>.filled(64, 'b').join();
  final manifestSha = List<String>.filled(64, 'c').join();

  test('pinned Ed25519 verifier accepts exact payload and rejects tampering', () async {
    final algorithm = Ed25519();
    final keyPair = await algorithm.newKeyPair();
    final publicKey = await keyPair.extractPublicKey();
    final verifier = SignedPayloadVerifier(
      expectedKeyId: 'test-key-1',
      publicKeyBase64: base64Encode(publicKey.bytes),
    );

    final payload = <String, Object?>{
      'schema': 'musitu.forge.custody_receipt.v1',
      'receipt_id': 'receipt-1',
      'evidence_id': 'evidence-1',
      'asset_sha256': assetSha,
      'envelope_sha256': envelopeSha,
      'manifest_sha256': manifestSha,
      'custody_status': 'SERVER_SEALED',
      'committed_at': '2026-09-12T06:00:00Z',
    };
    final signature = await algorithm.sign(
      utf8.encode(canonicalJson(payload)),
      keyPair: keyPair,
    );
    final signatureEnvelope = <String, Object?>{
      'algorithm': 'Ed25519',
      'key_id': 'test-key-1',
      'value_base64': base64Encode(signature.bytes),
    };

    await verifier.verify(payload: payload, signature: signatureEnvelope);

    final tampered = <String, Object?>{...payload, 'custody_status': 'ALTERED'};
    await expectLater(
      verifier.verify(payload: tampered, signature: signatureEnvelope),
      throwsA(isA<FormatException>()),
    );
  });

  test('verified live authority status binds signature, self-digest, and assignment', () async {
    final algorithm = Ed25519();
    final keyPair = await algorithm.newKeyPair();
    final publicKey = await keyPair.extractPublicKey();
    final verifier = SignedPayloadVerifier(
      expectedKeyId: 'assignment-authority-1',
      publicKeyBase64: base64Encode(publicKey.bytes),
    );
    final protocolDigest = List<String>.filled(64, '9').join();
    final snapshotSha = List<String>.filled(64, '8').join();
    final unsigned = <String, Object?>{
      'schema': 'musitu.forge.authority_status.v1',
      'protocol_digest': protocolDigest,
      'organization_id': 'partner-1',
      'technician_id': 'tech-1',
      'assignment_id': 'assignment-1',
      'partner_active': true,
      'technician_active': true,
      'assignment_active': true,
      'custody_snapshot_sha256': snapshotSha,
      'custody_ledger_event_count': 12,
      'checked_at': DateTime.now()
          .toUtc()
          .subtract(const Duration(seconds: 2))
          .toIso8601String(),
    };
    final payload = <String, Object?>{
      ...unsigned,
      'status_sha256': digest.sha256
          .convert(utf8.encode(canonicalJson(unsigned)))
          .toString(),
    };
    final signature = await algorithm.sign(
      utf8.encode(canonicalJson(payload)),
      keyPair: keyPair,
    );
    await verifier.verify(
      payload: payload,
      signature: {
        'algorithm': 'Ed25519',
        'key_id': 'assignment-authority-1',
        'value_base64': base64Encode(signature.bytes),
      },
    );

    final status = VerifiedAuthorityStatus.fromJson(payload);
    expect(status.active, isTrue);
    expect(status.revoked, isFalse);
    expect(
      () => status.validateBinding(
        technicianId: 'tech-1',
        assignmentId: 'assignment-1',
        protocolDigest: protocolDigest,
      ),
      returnsNormally,
    );
    expect(
      () => status.validateBinding(
        technicianId: 'tech-1',
        assignmentId: 'different-assignment',
        protocolDigest: protocolDigest,
      ),
      throwsFormatException,
    );
  });

  test('authority status self-digest rejects unsigned-field tampering', () {
    final protocolDigest = List<String>.filled(64, '7').join();
    final unsigned = <String, Object?>{
      'schema': 'musitu.forge.authority_status.v1',
      'protocol_digest': protocolDigest,
      'organization_id': 'partner-1',
      'technician_id': 'tech-1',
      'assignment_id': 'assignment-1',
      'partner_active': true,
      'technician_active': true,
      'assignment_active': true,
      'custody_snapshot_sha256': List<String>.filled(64, '6').join(),
      'custody_ledger_event_count': 9,
      'checked_at': DateTime.now()
          .toUtc()
          .subtract(const Duration(seconds: 2))
          .toIso8601String(),
    };
    final payload = <String, Object?>{
      ...unsigned,
      'status_sha256': digest.sha256
          .convert(utf8.encode(canonicalJson(unsigned)))
          .toString(),
    };
    final tampered = <String, Object?>{
      ...payload,
      'assignment_active': false,
    };
    expect(
      () => VerifiedAuthorityStatus.fromJson(tampered),
      throwsFormatException,
    );
  });

  test('signed receipt binding includes canonical transfer manifest digest', () {
    final receipt = SignedCustodyReceipt(
      receipt: {
        'schema': 'musitu.forge.custody_receipt.v1',
        'receipt_id': 'receipt-1',
        'evidence_id': 'evidence-1',
        'asset_sha256': assetSha,
        'envelope_sha256': envelopeSha,
        'manifest_sha256': manifestSha,
        'custody_status': 'SERVER_SEALED',
        'committed_at': '2026-09-12T06:00:00Z',
      },
      signature: const {
        'algorithm': 'Ed25519',
        'key_id': 'test-key-1',
        'value_base64': 'not-used-by-binding-test',
      },
    );

    expect(
      () => receipt.validateBinding(
        evidenceId: 'evidence-1',
        assetSha256: assetSha,
        envelopeSha256: envelopeSha,
        manifestSha256: manifestSha,
      ),
      returnsNormally,
    );
    expect(
      () => receipt.validateBinding(
        evidenceId: 'evidence-1',
        assetSha256: assetSha,
        envelopeSha256: envelopeSha,
        manifestSha256: List<String>.filled(64, 'd').join(),
      ),
      throwsFormatException,
    );
  });

  test('API config rejects cleartext non-local transport', () {
    expect(
      () => ForgeApiConfig(
        baseUrl: 'http://example.com',
        assignmentAuthorityKeyId: 'assignment-key',
        assignmentAuthorityPublicKeyBase64: base64Encode(List<int>.filled(32, 1)),
        receiptAuthorityKeyId: 'receipt-key',
        receiptAuthorityPublicKeyBase64: base64Encode(List<int>.filled(32, 2)),
      ),
      throwsA(isA<FormatException>()),
    );
  });
}
