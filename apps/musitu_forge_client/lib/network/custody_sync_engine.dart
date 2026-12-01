import 'dart:convert';

import 'package:crypto/crypto.dart' as digest;

import '../storage/encrypted_evidence_store.dart';
import 'custody_api.dart';

class CustodySyncEngine {
  CustodySyncEngine({required this.store, required this.api});

  final EncryptedEvidenceStore store;
  final ForgeCustodyApi api;

  Future<SyncSummary> syncPending({int? limit}) async {
    final pending = await store.pending();
    final selected = limit == null ? pending : pending.take(limit).toList();
    var committed = 0;
    var retryableFailures = 0;
    var rejected = 0;

    for (final item in selected) {
      try {
        final result = await syncEvidence(item.evidenceId);
        if (result == EvidenceQueueState.serverSealed) committed++;
      } on ForgeApiException catch (error) {
        if (isRecoverableCustodyTransportFailure(error)) {
          retryableFailures++;
        } else {
          rejected++;
        }
      } on FormatException {
        rejected++;
      } catch (_) {
        retryableFailures++;
      }
    }
    return SyncSummary(
      attempted: selected.length,
      committed: committed,
      retryableFailures: retryableFailures,
      rejected: rejected,
    );
  }

  Future<String> syncEvidence(String evidenceId) async {
    final current = await store.snapshot(evidenceId);
    if (current == null) throw StateError('evidence_not_found:$evidenceId');
    if (current.state == EvidenceQueueState.serverSealed) return current.state;
    if (current.state == EvidenceQueueState.rejected) {
      throw StateError('evidence_permanently_rejected:$evidenceId');
    }

    try {
      final manifest = await store.readManifest(evidenceId);
      if (manifest['manifest_sha256'] != current.manifestSha256) {
        throw const FormatException('local_manifest_binding_mismatch');
      }
      _validateAdmissionManifest(manifest);

      UploadSession session;
      if (current.uploadSessionId == null || current.uploadSessionId!.isEmpty) {
        session = await api.initiateUpload(
          manifest: manifest,
          chunkSize: store.chunkSize,
          chunkCount: current.chunkCount,
        );
      } else {
        session = await api.resumeUpload(current.uploadSessionId!);
      }
      if (session.evidenceId != evidenceId || session.chunkCount != current.chunkCount) {
        throw const FormatException('upload_session_binding_mismatch');
      }

      await store.beginUpload(
        evidenceId: evidenceId,
        sessionId: session.sessionId,
        nextChunkIndex: session.nextChunkIndex,
      );

      for (var index = session.nextChunkIndex; index < current.chunkCount; index++) {
        final chunk = await store.readPlainChunk(evidenceId, index);
        final chunkSha = digest.sha256.convert(chunk).toString();
        await api.uploadChunk(
          sessionId: session.sessionId,
          index: index,
          bytes: chunk,
          chunkSha256: chunkSha,
        );
        await store.markChunkUploaded(
          evidenceId: evidenceId,
          nextChunkIndex: index + 1,
        );
      }

      final receipt = await api.commitUpload(
        sessionId: session.sessionId,
        evidenceId: evidenceId,
        assetSha256: current.assetSha256,
        envelopeSha256: current.envelopeSha256,
        manifestSha256: current.manifestSha256,
      );
      _validateVideoDerivationReceipt(manifest, receipt);
      await store.markCommitted(
        evidenceId: evidenceId,
        signedReceipt: receipt.toJson(),
      );
      return EvidenceQueueState.serverSealed;
    } on ForgeApiException catch (error) {
      if (isExpiredUploadSessionFailure(error)) {
        await store.resetUploadSessionForRetry(evidenceId, error);
      } else if (isRecoverableCustodyTransportFailure(error)) {
        await store.markRetryableFailure(evidenceId, error);
      } else {
        await store.markRejected(evidenceId, error);
      }
      rethrow;
    } on FormatException catch (error) {
      await store.markRejected(evidenceId, error);
      rethrow;
    } catch (error) {
      await store.markRetryableFailure(evidenceId, error);
      rethrow;
    }
  }

  void _validateAdmissionManifest(Map<String, Object?> manifest) {
    final privacy = manifest['privacy_review'];
    if (privacy is! Map || privacy['status'] != 'APPROVED' || privacy['human_review_confirmed'] != true) {
      throw const FormatException('privacy_review_required_before_upload');
    }
    final mediaKind = (manifest['media_kind'] ?? '').toString();
    if (mediaKind == 'video') {
      final plan = manifest['video_sequence_plan'];
      if (plan is! Map || plan['derivation_status'] != 'SERVER_DERIVATION_REQUIRED') {
        throw const FormatException('video_sequence_plan_required_before_upload');
      }
    }
  }

  void _validateVideoDerivationReceipt(
    Map<String, Object?> manifest,
    SignedCustodyReceipt receipt,
  ) {
    if ((manifest['media_kind'] ?? '').toString() != 'video') return;
    final plan = manifest['video_sequence_plan'];
    if (plan is! Map) {
      throw const FormatException('video_sequence_plan_missing');
    }
    final planSha = (plan['plan_sha256'] ?? '').toString();
    final requiredFrames = _int(plan['required_frame_count']);
    final signed = receipt.receipt;
    if (signed['video_sequence_plan_sha256'] != planSha ||
        signed['video_sequence_derivation_status'] != 'DERIVED_AND_VALIDATED') {
      throw const FormatException('video_sequence_receipt_not_validated');
    }
    final derivedCount = _int(signed['derived_frame_count']);
    if (derivedCount < requiredFrames) {
      throw const FormatException('video_sequence_frame_count_insufficient');
    }
    final framesManifestSha = (signed['derived_frames_manifest_sha256'] ?? '').toString();
    if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(framesManifestSha)) {
      throw const FormatException('derived_frames_manifest_sha256_invalid');
    }
  }
}

class SyncSummary {
  const SyncSummary({
    required this.attempted,
    required this.committed,
    required this.retryableFailures,
    required this.rejected,
  });

  final int attempted;
  final int committed;
  final int retryableFailures;
  final int rejected;
}

bool isRecoverableCustodyTransportFailure(ForgeApiException error) {
  if (error.retryable) return true;
  if (error.statusCode != 401) return false;
  return const {
    'bearer_token_invalid',
    'bearer_session_unknown',
    'bearer_session_expired',
    'upload_session_expired',
  }.contains(custodyApiErrorCode(error));
}

bool isExpiredUploadSessionFailure(ForgeApiException error) =>
    error.statusCode == 401 && custodyApiErrorCode(error) == 'upload_session_expired';

String? custodyApiErrorCode(ForgeApiException error) {
  try {
    final decoded = jsonDecode(error.body);
    if (decoded is! Map || decoded['schema'] != 'musitu.forge.api_error.v1') {
      return null;
    }
    final code = decoded['error'];
    if (code is String && code.isNotEmpty) return code;
  } catch (_) {
    return null;
  }
  return null;
}

int _int(Object? value) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  return int.parse(value.toString());
}
