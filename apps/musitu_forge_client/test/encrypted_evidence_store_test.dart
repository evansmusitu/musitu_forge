import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sembast/sembast_memory.dart';

import 'package:musitu_forge_client/domain/field_custody_contract.dart';
import 'package:musitu_forge_client/security/device_secrets.dart';
import 'package:musitu_forge_client/storage/encrypted_evidence_store.dart';

class _StaticKeyProvider implements QueueKeyProvider {
  _StaticKeyProvider(this.key);

  final SecretKey key;

  @override
  Future<SecretKey> queueKey() async => key;
}

void main() {
  late SecretKey key;

  setUp(() async {
    key = await AesGcm.with256bits().newSecretKey();
  });

  test('encrypted queue round-trips bytes and persists manifest/cursor/receipt', () async {
    final database = await databaseFactoryMemory.openDatabase('queue');
    final store = EncryptedEvidenceStore(
      database: database,
      keyProvider: _StaticKeyProvider(key),
      chunkSize: 4,
    );
    final bytes = Uint8List.fromList(utf8.encode('MUSITU-FORGE-EVIDENCE'));
    final candidate = _candidate(bytes);

    final queued = await store.put(
      candidate: candidate,
      mediaBytes: bytes,
      clientExtensions: const {
        'privacy_review': {
          'schema': 'musitu.forge.client_privacy_review.v1',
          'human_review_confirmed': true,
        },
      },
    );
    expect(queued.state, EvidenceQueueState.localEncrypted);
    expect(queued.chunkCount, greaterThan(1));
    expect(queued.manifestSha256, hasLength(64));
    expect(await store.readMedia(candidate.evidenceId), bytes);

    final manifest = await store.readManifest(candidate.evidenceId);
    expect(manifest['asset_sha256'], candidate.assetSha256);
    expect(manifest['custody_status'], 'LOCAL_UNSEALED');
    expect(manifest['manifest_sha256'], queued.manifestSha256);
    final extensions = manifest['client_extensions'] as Map;
    final privacy = extensions['privacy_review'] as Map;
    expect(privacy['human_review_confirmed'], isTrue);

    await store.beginUpload(
      evidenceId: candidate.evidenceId,
      sessionId: 'session-1',
      nextChunkIndex: 1,
    );
    await store.markChunkUploaded(
      evidenceId: candidate.evidenceId,
      nextChunkIndex: 2,
    );
    final resumed = await store.snapshot(candidate.evidenceId);
    expect(resumed?.state, EvidenceQueueState.uploading);
    expect(resumed?.nextChunkIndex, 2);
    expect(resumed?.uploadSessionId, 'session-1');
    expect(resumed?.manifestSha256, queued.manifestSha256);

    await store.markCommitted(
      evidenceId: candidate.evidenceId,
      signedReceipt: {
        'schema': 'musitu.forge.signed_custody_receipt.v1',
        'receipt': {
          'receipt_id': 'receipt-1',
          'manifest_sha256': queued.manifestSha256,
        },
        'signature': {'value_base64': 'signed'},
      },
    );
    final sealed = await store.snapshot(candidate.evidenceId);
    expect(sealed?.state, EvidenceQueueState.serverSealed);
    expect(sealed?.receiptSha256, hasLength(64));
    expect(await store.readSignedReceipt(candidate.evidenceId), isNotNull);
    expect((await store.all()).single.isCommitted, isTrue);

    await store.close();
  });

  test('expired remote upload session resets cursor without deleting encrypted evidence', () async {
    final database = await databaseFactoryMemory.openDatabase('queue-reset');
    final store = EncryptedEvidenceStore(
      database: database,
      keyProvider: _StaticKeyProvider(key),
      chunkSize: 4,
    );
    final bytes = Uint8List.fromList(utf8.encode('MUSITU-FORGE-RETRY'));
    final candidate = _candidate(bytes);
    final queued = await store.put(candidate: candidate, mediaBytes: bytes);

    await store.beginUpload(
      evidenceId: candidate.evidenceId,
      sessionId: 'expired-session',
      nextChunkIndex: 2,
    );
    await store.resetUploadSessionForRetry(
      candidate.evidenceId,
      StateError('upload_session_expired'),
    );

    final reset = await store.snapshot(candidate.evidenceId);
    expect(reset?.state, EvidenceQueueState.failedRetryable);
    expect(reset?.uploadSessionId, isNull);
    expect(reset?.nextChunkIndex, 0);
    expect(reset?.manifestSha256, queued.manifestSha256);
    expect(await store.readMedia(candidate.evidenceId), bytes);
    expect((await store.pending()).map((item) => item.evidenceId), contains(candidate.evidenceId));

    await store.close();
  });

  test('queue rejects bytes that do not match the candidate digest', () async {
    final database = await databaseFactoryMemory.openDatabase('queue-mismatch');
    final store = EncryptedEvidenceStore(
      database: database,
      keyProvider: _StaticKeyProvider(key),
      chunkSize: 4,
    );
    final bytes = Uint8List.fromList(utf8.encode('evidence'));
    final candidate = _candidate(bytes);

    await expectLater(
      store.put(
        candidate: candidate,
        mediaBytes: Uint8List.fromList(utf8.encode('different')),
      ),
      throwsA(isA<FormatException>()),
    );
    await store.close();
  });
}

LocalEvidenceCandidate _candidate(Uint8List bytes) {
  final assignment = CaptureAssignment(
    assignmentId: 'assignment-1',
    organizationId: 'org-1',
    technicianId: 'tech-1',
    siteId: 'site-1',
    equipmentInstanceId: 'equipment-1',
    manufacturer: 'Victron',
    model: 'Quattro-48-5000',
    protocolDigest: ForgeFieldProtocol.digest,
    assignedAt: '2026-09-12T06:00:00Z',
  );
  return LocalEvidenceCandidate(
    evidenceId: 'evidence-1',
    assignment: assignment,
    assetSha256: sha256.convert(bytes).toString(),
    byteLength: bytes.length,
    originalName: 'capture.jpg',
    mediaKind: 'image',
    phase: 'healthy',
    view: 'full_equipment',
    capturedAt: '2026-09-12T06:01:00Z',
    permissionConfirmed: true,
    safetyConfirmed: true,
  );
}
