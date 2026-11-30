import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as digest;
import 'package:cryptography/cryptography.dart';
import 'package:sembast/blob.dart';
import 'package:sembast/sembast.dart';

import '../domain/field_custody_contract.dart';
import '../security/device_secrets.dart';
import 'database_factory.dart';

class EvidenceQueueState {
  const EvidenceQueueState._();

  static const localEncrypted = 'LOCAL_ENCRYPTED';
  static const uploading = 'UPLOADING';
  static const failedRetryable = 'FAILED_RETRYABLE';
  static const rejected = 'REJECTED';
  static const serverSealed = 'SERVER_SEALED';
}

class EvidenceQueueSnapshot {
  const EvidenceQueueSnapshot({
    required this.evidenceId,
    required this.state,
    required this.createdAt,
    required this.byteLength,
    required this.chunkCount,
    required this.nextChunkIndex,
    required this.envelopeSha256,
    required this.manifestSha256,
    required this.assetSha256,
    this.uploadSessionId,
    this.lastError,
    this.receiptSha256,
  });

  final String evidenceId;
  final String state;
  final String createdAt;
  final int byteLength;
  final int chunkCount;
  final int nextChunkIndex;
  final String envelopeSha256;
  final String manifestSha256;
  final String assetSha256;
  final String? uploadSessionId;
  final String? lastError;
  final String? receiptSha256;

  bool get isCommitted => state == EvidenceQueueState.serverSealed;
}

class EncryptedEvidenceStore {
  EncryptedEvidenceStore({
    required Database database,
    required QueueKeyProvider keyProvider,
    this.chunkSize = 512 * 1024,
    this.maximumEvidenceBytes = 512 * 1024 * 1024,
  })  : _database = database,
        _keyProvider = keyProvider;

  static Future<EncryptedEvidenceStore> open({
    required QueueKeyProvider keyProvider,
  }) async {
    return EncryptedEvidenceStore(
      database: await openForgeDatabase(),
      keyProvider: keyProvider,
    );
  }

  final Database _database;
  final QueueKeyProvider _keyProvider;
  final int chunkSize;
  final int maximumEvidenceBytes;
  final AesGcm _cipher = AesGcm.with256bits();

  final StoreRef<String, Map<String, Object?>> _evidence =
      stringMapStoreFactory.store('evidence');
  final StoreRef<String, Map<String, Object?>> _chunks =
      stringMapStoreFactory.store('evidence_chunks');

  Future<void> close() => _database.close();

  Future<EvidenceQueueSnapshot> put({
    required LocalEvidenceCandidate candidate,
    required Uint8List mediaBytes,
    Map<String, Object?> clientExtensions = const {},
  }) async {
    candidate.validate();
    if (mediaBytes.isEmpty) throw const FormatException('asset_empty');
    if (mediaBytes.length > maximumEvidenceBytes) {
      throw const FormatException('asset_exceeds_offline_queue_limit');
    }
    final actualSha = digest.sha256.convert(mediaBytes).toString();
    if (actualSha != candidate.assetSha256) {
      throw const FormatException('asset_sha256_mismatch');
    }
    if (await _evidence.record(candidate.evidenceId).exists(_database)) {
      throw StateError('evidence_id_already_queued');
    }

    final normalizedExtensions = _normalizeMap(clientExtensions);
    final key = await _keyProvider.queueKey();
    final envelopeSha = candidate.envelopeSha256();
    final manifestWithoutDigest = <String, Object?>{
      ...candidate.canonicalPayload(),
      'envelope_sha256': envelopeSha,
      'queue_schema': 'musitu.forge.encrypted_offline_queue.v1',
      'client_extensions': normalizedExtensions,
    };
    final manifestSha = digest.sha256
        .convert(utf8.encode(_canonicalJson(manifestWithoutDigest)))
        .toString();
    final manifest = <String, Object?>{
      ...manifestWithoutDigest,
      'manifest_sha256': manifestSha,
    };
    final manifestBox = await _encrypt(
      utf8.encode(_canonicalJson(manifest)),
      key: key,
      aad: 'manifest:${candidate.evidenceId}:$manifestSha',
    );

    final chunkBoxes = <Blob>[];
    for (var offset = 0; offset < mediaBytes.length; offset += chunkSize) {
      final end = (offset + chunkSize < mediaBytes.length)
          ? offset + chunkSize
          : mediaBytes.length;
      final index = chunkBoxes.length;
      final box = await _encrypt(
        Uint8List.sublistView(mediaBytes, offset, end),
        key: key,
        aad: _chunkAad(candidate.evidenceId, index, actualSha),
      );
      chunkBoxes.add(box);
    }

    final createdAt = DateTime.now().toUtc().toIso8601String();
    await _database.transaction((transaction) async {
      for (var index = 0; index < chunkBoxes.length; index++) {
        await _chunks.record(_chunkKey(candidate.evidenceId, index)).put(
          transaction,
          <String, Object?>{
            'schema': 'musitu.forge.encrypted_chunk.v1',
            'evidence_id': candidate.evidenceId,
            'chunk_index': index,
            'ciphertext': chunkBoxes[index],
          },
        );
      }
      await _evidence.record(candidate.evidenceId).put(
        transaction,
        <String, Object?>{
          'schema': 'musitu.forge.encrypted_offline_queue_record.v2',
          'state': EvidenceQueueState.localEncrypted,
          'created_at': createdAt,
          'byte_length': mediaBytes.length,
          'chunk_size': chunkSize,
          'chunk_count': chunkBoxes.length,
          'next_chunk_index': 0,
          'asset_sha256': actualSha,
          'envelope_sha256': envelopeSha,
          'manifest_sha256': manifestSha,
          'manifest_ciphertext': manifestBox,
          'upload_session_id': null,
          'last_error': null,
          'receipt_ciphertext': null,
          'receipt_sha256': null,
        },
      );
    });
    return (await snapshot(candidate.evidenceId))!;
  }

  Future<Map<String, Object?>> readManifest(String evidenceId) async {
    final row = await _requireRow(evidenceId);
    final blob = row['manifest_ciphertext'];
    if (blob is! Blob) throw StateError('encrypted_manifest_missing');
    final manifestSha = row['manifest_sha256']?.toString();
    if (manifestSha == null || !_isSha256(manifestSha)) {
      throw StateError('manifest_sha256_missing');
    }
    final key = await _keyProvider.queueKey();
    final clear = await _decrypt(
      blob,
      key: key,
      aad: 'manifest:$evidenceId:$manifestSha',
    );
    final decoded = jsonDecode(utf8.decode(clear));
    if (decoded is! Map) throw StateError('encrypted_manifest_invalid');
    final manifest = decoded.map((key, value) => MapEntry(key.toString(), value));
    if (manifest['manifest_sha256'] != manifestSha) {
      throw StateError('manifest_digest_binding_failure');
    }
    final withoutDigest = <String, Object?>{...manifest}..remove('manifest_sha256');
    final actualSha = digest.sha256
        .convert(utf8.encode(_canonicalJson(withoutDigest)))
        .toString();
    if (actualSha != manifestSha) {
      throw StateError('manifest_integrity_failure');
    }
    return manifest;
  }

  Future<Uint8List> readPlainChunk(String evidenceId, int index) async {
    final row = await _requireRow(evidenceId);
    final count = _asInt(row['chunk_count']);
    if (index < 0 || index >= count) {
      throw RangeError.range(index, 0, count - 1, 'index');
    }
    final chunk = await _chunks.record(_chunkKey(evidenceId, index)).get(_database);
    if (chunk == null || chunk['ciphertext'] is! Blob) {
      throw StateError('encrypted_chunk_missing:$index');
    }
    final key = await _keyProvider.queueKey();
    final clear = await _decrypt(
      chunk['ciphertext']! as Blob,
      key: key,
      aad: _chunkAad(evidenceId, index, row['asset_sha256'].toString()),
    );
    return Uint8List.fromList(clear);
  }

  Future<Uint8List> readMedia(String evidenceId) async {
    final row = await _requireRow(evidenceId);
    final builder = BytesBuilder(copy: false);
    final count = _asInt(row['chunk_count']);
    for (var index = 0; index < count; index++) {
      builder.add(await readPlainChunk(evidenceId, index));
    }
    final bytes = builder.takeBytes();
    final actual = digest.sha256.convert(bytes).toString();
    if (actual != row['asset_sha256']) {
      throw StateError('offline_asset_integrity_failure');
    }
    return bytes;
  }

  Future<EvidenceQueueSnapshot?> snapshot(String evidenceId) async {
    final row = await _evidence.record(evidenceId).get(_database);
    if (row == null) return null;
    return _snapshotFromRow(evidenceId, row);
  }

  Future<List<EvidenceQueueSnapshot>> all() async {
    final records = await _evidence.find(
      _database,
      finder: Finder(sortOrders: [SortOrder('created_at', false)]),
    );
    return [
      for (final record in records) _snapshotFromRow(record.key, record.value),
    ];
  }

  Future<List<EvidenceQueueSnapshot>> pending() async {
    final records = await all();
    return [
      for (final record in records)
        if (record.state != EvidenceQueueState.serverSealed &&
            record.state != EvidenceQueueState.rejected)
          record,
    ];
  }

  Future<void> beginUpload({
    required String evidenceId,
    required String sessionId,
    required int nextChunkIndex,
  }) async {
    if (sessionId.trim().isEmpty) throw const FormatException('session_id_required');
    final row = await _requireRow(evidenceId);
    final count = _asInt(row['chunk_count']);
    if (nextChunkIndex < 0 || nextChunkIndex > count) {
      throw const FormatException('upload_cursor_invalid');
    }
    await _evidence.record(evidenceId).update(_database, {
      'state': EvidenceQueueState.uploading,
      'upload_session_id': sessionId,
      'next_chunk_index': nextChunkIndex,
      'last_error': null,
    });
  }

  Future<void> markChunkUploaded({
    required String evidenceId,
    required int nextChunkIndex,
  }) async {
    final row = await _requireRow(evidenceId);
    final count = _asInt(row['chunk_count']);
    if (nextChunkIndex < 0 || nextChunkIndex > count) {
      throw const FormatException('upload_cursor_invalid');
    }
    await _evidence.record(evidenceId).update(_database, {
      'state': EvidenceQueueState.uploading,
      'next_chunk_index': nextChunkIndex,
      'last_error': null,
    });
  }

  Future<void> markRetryableFailure(String evidenceId, Object error) async {
    await _requireRow(evidenceId);
    await _evidence.record(evidenceId).update(_database, {
      'state': EvidenceQueueState.failedRetryable,
      'last_error': error.toString(),
    });
  }

  Future<void> resetUploadSessionForRetry(String evidenceId, Object error) async {
    await _requireRow(evidenceId);
    await _evidence.record(evidenceId).update(_database, {
      'state': EvidenceQueueState.failedRetryable,
      'upload_session_id': null,
      'next_chunk_index': 0,
      'last_error': error.toString(),
    });
  }

  Future<void> markRejected(String evidenceId, Object error) async {
    await _requireRow(evidenceId);
    await _evidence.record(evidenceId).update(_database, {
      'state': EvidenceQueueState.rejected,
      'last_error': error.toString(),
    });
  }

  Future<void> markCommitted({
    required String evidenceId,
    required Map<String, Object?> signedReceipt,
  }) async {
    final row = await _requireRow(evidenceId);
    final key = await _keyProvider.queueKey();
    final canonical = _canonicalJson(signedReceipt);
    final receiptSha = digest.sha256.convert(utf8.encode(canonical)).toString();
    final receiptBox = await _encrypt(
      utf8.encode(canonical),
      key: key,
      aad: 'receipt:$evidenceId',
    );
    await _evidence.record(evidenceId).update(_database, {
      'state': EvidenceQueueState.serverSealed,
      'next_chunk_index': _asInt(row['chunk_count']),
      'last_error': null,
      'receipt_ciphertext': receiptBox,
      'receipt_sha256': receiptSha,
    });
  }

  Future<Map<String, Object?>?> readSignedReceipt(String evidenceId) async {
    final row = await _requireRow(evidenceId);
    final blob = row['receipt_ciphertext'];
    if (blob == null) return null;
    if (blob is! Blob) throw StateError('receipt_ciphertext_invalid');
    final key = await _keyProvider.queueKey();
    final clear = await _decrypt(blob, key: key, aad: 'receipt:$evidenceId');
    final decoded = jsonDecode(utf8.decode(clear));
    if (decoded is! Map) throw StateError('receipt_payload_invalid');
    return decoded.map((key, value) => MapEntry(key.toString(), value));
  }

  Future<void> delete(String evidenceId) async {
    final row = await _requireRow(evidenceId);
    final count = _asInt(row['chunk_count']);
    await _database.transaction((transaction) async {
      for (var index = 0; index < count; index++) {
        await _chunks.record(_chunkKey(evidenceId, index)).delete(transaction);
      }
      await _evidence.record(evidenceId).delete(transaction);
    });
  }

  Future<Map<String, Object?>> _requireRow(String evidenceId) async {
    final row = await _evidence.record(evidenceId).get(_database);
    if (row == null) throw StateError('evidence_not_found:$evidenceId');
    return row;
  }

  Future<Blob> _encrypt(
    List<int> clearText, {
    required SecretKey key,
    required String aad,
  }) async {
    final box = await _cipher.encrypt(
      clearText,
      secretKey: key,
      nonce: _cipher.newNonce(),
      aad: utf8.encode(aad),
    );
    return Blob(Uint8List.fromList(box.concatenation()));
  }

  Future<List<int>> _decrypt(
    Blob blob, {
    required SecretKey key,
    required String aad,
  }) {
    final box = SecretBox.fromConcatenation(
      blob.bytes,
      nonceLength: _cipher.nonceLength,
      macLength: _cipher.macAlgorithm.macLength,
      copy: false,
    );
    return _cipher.decrypt(box, secretKey: key, aad: utf8.encode(aad));
  }

  EvidenceQueueSnapshot _snapshotFromRow(
    String evidenceId,
    Map<String, Object?> row,
  ) {
    final manifestSha = row['manifest_sha256']?.toString();
    if (manifestSha == null || !_isSha256(manifestSha)) {
      throw StateError('manifest_sha256_missing:$evidenceId');
    }
    return EvidenceQueueSnapshot(
      evidenceId: evidenceId,
      state: row['state'].toString(),
      createdAt: row['created_at'].toString(),
      byteLength: _asInt(row['byte_length']),
      chunkCount: _asInt(row['chunk_count']),
      nextChunkIndex: _asInt(row['next_chunk_index']),
      envelopeSha256: row['envelope_sha256'].toString(),
      manifestSha256: manifestSha,
      assetSha256: row['asset_sha256'].toString(),
      uploadSessionId: row['upload_session_id']?.toString(),
      lastError: row['last_error']?.toString(),
      receiptSha256: row['receipt_sha256']?.toString(),
    );
  }

  static int _asInt(Object? value) {
    if (value is int) return value;
    if (value is num) return value.toInt();
    return int.parse(value.toString());
  }

  static String _chunkKey(String evidenceId, int index) => '$evidenceId:$index';

  static String _chunkAad(String evidenceId, int index, String assetSha256) =>
      'musitu-forge-chunk-v1:$evidenceId:$index:$assetSha256';

  static bool _isSha256(String value) => RegExp(r'^[a-f0-9]{64}$').hasMatch(value);

  static Map<String, Object?> _normalizeMap(Map<String, Object?> input) {
    final normalized = _normalizeJson(input);
    if (normalized is! Map<String, Object?>) {
      throw const FormatException('client_extensions_invalid');
    }
    jsonEncode(normalized);
    return normalized;
  }

  static Object? _normalizeJson(Object? input) {
    if (input is Map) {
      final keys = input.keys.map((key) => key.toString()).toList()..sort();
      return <String, Object?>{
        for (final key in keys) key: _normalizeJson(input[key]),
      };
    }
    if (input is Iterable) return input.map(_normalizeJson).toList();
    if (input == null || input is String || input is bool || input is num) return input;
    throw const FormatException('client_extensions_not_json_safe');
  }

  static String _canonicalJson(Object? value) => jsonEncode(_normalizeJson(value));
}
