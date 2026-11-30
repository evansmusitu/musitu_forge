import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as digest;
import 'package:cryptography/cryptography.dart';
import 'package:http/http.dart' as http;

import '../domain/field_custody_contract.dart';
import '../security/device_secrets.dart';

class ForgeApiConfig {
  ForgeApiConfig({
    required String baseUrl,
    required this.assignmentAuthorityKeyId,
    required this.assignmentAuthorityPublicKeyBase64,
    required this.receiptAuthorityKeyId,
    required this.receiptAuthorityPublicKeyBase64,
  }) : baseUri = Uri.parse(baseUrl) {
    validate();
  }

  factory ForgeApiConfig.fromEnvironment() {
    const baseUrl = String.fromEnvironment('FORGE_API_BASE_URL');
    const assignmentKeyId = String.fromEnvironment('FORGE_ASSIGNMENT_KEY_ID');
    const assignmentPublicKey =
        String.fromEnvironment('FORGE_ASSIGNMENT_PUBLIC_KEY_B64');
    const receiptKeyId = String.fromEnvironment('FORGE_RECEIPT_KEY_ID');
    const receiptPublicKey =
        String.fromEnvironment('FORGE_RECEIPT_PUBLIC_KEY_B64');
    return ForgeApiConfig(
      baseUrl: baseUrl,
      assignmentAuthorityKeyId: assignmentKeyId,
      assignmentAuthorityPublicKeyBase64: assignmentPublicKey,
      receiptAuthorityKeyId: receiptKeyId,
      receiptAuthorityPublicKeyBase64: receiptPublicKey,
    );
  }

  final Uri baseUri;
  final String assignmentAuthorityKeyId;
  final String assignmentAuthorityPublicKeyBase64;
  final String receiptAuthorityKeyId;
  final String receiptAuthorityPublicKeyBase64;

  void validate() {
    if (!baseUri.hasScheme || baseUri.host.isEmpty) {
      throw const FormatException('forge_api_base_url_required');
    }
    final localhost = baseUri.host == 'localhost' ||
        baseUri.host == '127.0.0.1' ||
        baseUri.host == '::1';
    if (baseUri.scheme != 'https' && !(localhost && baseUri.scheme == 'http')) {
      throw const FormatException('forge_api_https_required');
    }
    if (baseUri.userInfo.isNotEmpty || baseUri.fragment.isNotEmpty) {
      throw const FormatException('forge_api_base_url_invalid');
    }
    _validateEd25519Key(
      assignmentAuthorityKeyId,
      assignmentAuthorityPublicKeyBase64,
      'assignment',
    );
    _validateEd25519Key(
      receiptAuthorityKeyId,
      receiptAuthorityPublicKeyBase64,
      'receipt',
    );
  }

  static void _validateEd25519Key(String keyId, String encoded, String label) {
    if (keyId.trim().isEmpty) throw FormatException('${label}_key_id_required');
    try {
      if (base64Decode(encoded).length != 32) {
        throw FormatException('${label}_public_key_invalid');
      }
    } on FormatException {
      rethrow;
    } catch (_) {
      throw FormatException('${label}_public_key_invalid');
    }
  }
}

class SignedPayloadVerifier {
  SignedPayloadVerifier({
    required this.expectedKeyId,
    required String publicKeyBase64,
  }) : _publicKey = SimplePublicKey(
          base64Decode(publicKeyBase64),
          type: KeyPairType.ed25519,
        );

  final String expectedKeyId;
  final SimplePublicKey _publicKey;
  final Ed25519 _algorithm = Ed25519();

  Future<void> verify({
    required Map<String, Object?> payload,
    required Map<String, Object?> signature,
  }) async {
    if (signature['algorithm'] != 'Ed25519') {
      throw const FormatException('signature_algorithm_not_allowed');
    }
    if (signature['key_id'] != expectedKeyId) {
      throw const FormatException('signature_key_id_mismatch');
    }
    final encoded = (signature['value_base64'] ?? '').toString();
    List<int> signatureBytes;
    try {
      signatureBytes = base64Decode(encoded);
    } catch (_) {
      throw const FormatException('signature_base64_invalid');
    }
    if (signatureBytes.length != 64) {
      throw const FormatException('signature_length_invalid');
    }
    final valid = await _algorithm.verify(
      utf8.encode(canonicalJson(payload)),
      signature: Signature(signatureBytes, publicKey: _publicKey),
    );
    if (!valid) throw const FormatException('signature_verification_failed');
  }
}

class ForgeCustodyApi {
  ForgeCustodyApi({
    required this.config,
    required DeviceSecrets secrets,
    http.Client? client,
  })  : _secrets = secrets,
        _client = client ?? http.Client(),
        _assignmentVerifier = SignedPayloadVerifier(
          expectedKeyId: config.assignmentAuthorityKeyId,
          publicKeyBase64: config.assignmentAuthorityPublicKeyBase64,
        ),
        _receiptVerifier = SignedPayloadVerifier(
          expectedKeyId: config.receiptAuthorityKeyId,
          publicKeyBase64: config.receiptAuthorityPublicKeyBase64,
        );

  final ForgeApiConfig config;
  final DeviceSecrets _secrets;
  final http.Client _client;
  final SignedPayloadVerifier _assignmentVerifier;
  final SignedPayloadVerifier _receiptVerifier;

  void close() => _client.close();

  Future<List<CaptureAssignment>> fetchAssignments({
    required String technicianId,
  }) async {
    if (technicianId.trim().isEmpty) {
      throw const FormatException('technician_id_required');
    }
    final uri = config.baseUri.resolve('/v1/field/assignments').replace(
      queryParameters: {'technician_id': technicianId.trim()},
    );
    final response = await _client.get(uri, headers: await _headers());
    final body = _decodeResponse(response, expectedStatus: 200);
    if (body['schema'] != 'musitu.forge.assignment_batch.v1') {
      throw const FormatException('assignment_batch_schema_invalid');
    }
    final rawAssignments = body['assignments'];
    if (rawAssignments is! List) {
      throw const FormatException('assignment_batch_invalid');
    }
    final assignments = <CaptureAssignment>[];
    for (final raw in rawAssignments) {
      final envelope = _map(raw, 'signed_assignment_invalid');
      final payload = _map(envelope['payload'], 'assignment_payload_invalid');
      final signature = _map(envelope['signature'], 'assignment_signature_invalid');
      await _assignmentVerifier.verify(payload: payload, signature: signature);
      assignments.add(CaptureAssignment.fromJson(payload));
    }
    return assignments;
  }

  Future<VerifiedAuthorityStatus> fetchAuthorityStatus({
    required String technicianId,
    required String assignmentId,
  }) async {
    final technician = technicianId.trim();
    final assignment = assignmentId.trim();
    if (technician.isEmpty) {
      throw const FormatException('technician_id_required');
    }
    if (assignment.isEmpty) {
      throw const FormatException('assignment_id_required');
    }
    final uri = config.baseUri.resolve('/v1/field/authority-status').replace(
      queryParameters: {
        'technician_id': technician,
        'assignment_id': assignment,
      },
    );
    final response = await _client.get(uri, headers: await _headers());
    final body = _decodeResponse(response, expectedStatus: 200);
    if (body['schema'] != 'musitu.forge.signed_authority_status.v1') {
      throw const FormatException('authority_status_envelope_schema_invalid');
    }
    final payload = _map(body['payload'], 'authority_status_payload_invalid');
    final signature = _map(body['signature'], 'authority_status_signature_invalid');
    await _assignmentVerifier.verify(payload: payload, signature: signature);
    final status = VerifiedAuthorityStatus.fromJson(payload);
    status.validateBinding(
      technicianId: technician,
      assignmentId: assignment,
      protocolDigest: ForgeFieldProtocol.digest,
    );
    return status;
  }

  Future<UploadSession> initiateUpload({
    required Map<String, Object?> manifest,
    required int chunkSize,
    required int chunkCount,
  }) async {
    if (chunkSize <= 0 || chunkCount <= 0) {
      throw const FormatException('upload_chunk_geometry_invalid');
    }
    final manifestSha256 = (manifest['manifest_sha256'] ?? '').toString();
    _requireSha256(manifestSha256, 'manifest_sha256_invalid');
    final uri = config.baseUri.resolve('/v1/custody/uploads');
    final response = await _client.post(
      uri,
      headers: await _headers(jsonBody: true),
      body: jsonEncode({
        'schema': 'musitu.forge.custody_upload_intent.v1',
        'manifest': manifest,
        'manifest_sha256': manifestSha256,
        'chunk_size': chunkSize,
        'chunk_count': chunkCount,
      }),
    );
    return UploadSession.fromJson(
      _decodeResponse(response, expectedStatus: 201),
    );
  }

  Future<UploadSession> resumeUpload(String sessionId) async {
    final id = sessionId.trim();
    if (id.isEmpty) throw const FormatException('session_id_required');
    final uri = config.baseUri.resolve('/v1/custody/uploads/$id');
    final response = await _client.get(uri, headers: await _headers());
    return UploadSession.fromJson(
      _decodeResponse(response, expectedStatus: 200),
    );
  }

  Future<void> uploadChunk({
    required String sessionId,
    required int index,
    required Uint8List bytes,
    required String chunkSha256,
  }) async {
    if (sessionId.trim().isEmpty) throw const FormatException('session_id_required');
    if (index < 0 || bytes.isEmpty) throw const FormatException('upload_chunk_invalid');
    _requireSha256(chunkSha256, 'chunk_sha256_invalid');
    final uri = config.baseUri.resolve('/v1/custody/uploads/$sessionId/chunks/$index');
    final headers = await _headers();
    headers['Content-Type'] = 'application/octet-stream';
    headers['X-MUSITU-Chunk-SHA256'] = chunkSha256;
    final response = await _client.put(uri, headers: headers, body: bytes);
    _decodeResponse(response, expectedStatus: 204, allowEmpty: true);
  }

  Future<SignedCustodyReceipt> commitUpload({
    required String sessionId,
    required String evidenceId,
    required String assetSha256,
    required String envelopeSha256,
    required String manifestSha256,
  }) async {
    if (sessionId.trim().isEmpty) throw const FormatException('session_id_required');
    _requireSha256(assetSha256, 'asset_sha256_invalid');
    _requireSha256(envelopeSha256, 'envelope_sha256_invalid');
    _requireSha256(manifestSha256, 'manifest_sha256_invalid');
    final uri = config.baseUri.resolve('/v1/custody/uploads/$sessionId/commit');
    final response = await _client.post(
      uri,
      headers: await _headers(jsonBody: true),
      body: jsonEncode({
        'schema': 'musitu.forge.custody_commit_request.v1',
        'evidence_id': evidenceId,
        'asset_sha256': assetSha256,
        'envelope_sha256': envelopeSha256,
        'manifest_sha256': manifestSha256,
      }),
    );
    final body = _decodeResponse(response, expectedStatus: 201);
    if (body['schema'] != 'musitu.forge.signed_custody_receipt.v1') {
      throw const FormatException('custody_receipt_envelope_schema_invalid');
    }
    final receipt = _map(body['receipt'], 'custody_receipt_invalid');
    final signature = _map(body['signature'], 'custody_receipt_signature_invalid');
    await _receiptVerifier.verify(payload: receipt, signature: signature);
    final parsed = SignedCustodyReceipt(
      receipt: receipt,
      signature: signature,
    );
    parsed.validateBinding(
      evidenceId: evidenceId,
      assetSha256: assetSha256,
      envelopeSha256: envelopeSha256,
      manifestSha256: manifestSha256,
    );
    return parsed;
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

  Map<String, Object?> _decodeResponse(
    http.Response response, {
    required int expectedStatus,
    bool allowEmpty = false,
  }) {
    if (response.statusCode != expectedStatus) {
      throw ForgeApiException(
        statusCode: response.statusCode,
        body: response.body,
      );
    }
    if (allowEmpty && response.body.trim().isEmpty) return const {};
    final decoded = jsonDecode(response.body);
    return _map(decoded, 'forge_api_response_invalid');
  }
}

class VerifiedAuthorityStatus {
  const VerifiedAuthorityStatus({
    required this.organizationId,
    required this.technicianId,
    required this.assignmentId,
    required this.protocolDigest,
    required this.partnerActive,
    required this.technicianActive,
    required this.assignmentActive,
    required this.custodySnapshotSha256,
    required this.custodyLedgerEventCount,
    required this.checkedAt,
    required this.statusSha256,
  });

  factory VerifiedAuthorityStatus.fromJson(Map<String, Object?> json) {
    if (json['schema'] != 'musitu.forge.authority_status.v1') {
      throw const FormatException('authority_status_schema_invalid');
    }
    final protocolDigest = (json['protocol_digest'] ?? '').toString();
    final snapshotSha256 = (json['custody_snapshot_sha256'] ?? '').toString();
    final statusSha256 = (json['status_sha256'] ?? '').toString();
    _requireSha256(protocolDigest, 'authority_protocol_digest_invalid');
    _requireSha256(snapshotSha256, 'authority_snapshot_sha256_invalid');
    _requireSha256(statusSha256, 'authority_status_sha256_invalid');

    final checkedAtRaw = (json['checked_at'] ?? '').toString();
    final checkedAt = DateTime.tryParse(checkedAtRaw);
    if (checkedAt == null ||
        !checkedAtRaw.contains(RegExp(r'(Z|[+-]\d\d:\d\d)$'))) {
      throw const FormatException('authority_checked_at_invalid');
    }
    if (checkedAt.toUtc().isAfter(
          DateTime.now().toUtc().add(const Duration(minutes: 5)),
        )) {
      throw const FormatException('authority_checked_at_future_skew_invalid');
    }

    final partnerActive = _bool(json['partner_active'], 'partner_active_invalid');
    final technicianActive =
        _bool(json['technician_active'], 'technician_active_invalid');
    final assignmentActive =
        _bool(json['assignment_active'], 'assignment_active_invalid');
    final ledgerEventCount = _int(json['custody_ledger_event_count']);
    if (ledgerEventCount < 0) {
      throw const FormatException('authority_ledger_event_count_invalid');
    }

    final unsigned = Map<String, Object?>.from(json)..remove('status_sha256');
    final actualStatusSha = digest.sha256
        .convert(utf8.encode(canonicalJson(unsigned)))
        .toString();
    if (actualStatusSha != statusSha256) {
      throw const FormatException('authority_status_digest_mismatch');
    }

    return VerifiedAuthorityStatus(
      organizationId: (json['organization_id'] ?? '').toString(),
      technicianId: (json['technician_id'] ?? '').toString(),
      assignmentId: (json['assignment_id'] ?? '').toString(),
      protocolDigest: protocolDigest,
      partnerActive: partnerActive,
      technicianActive: technicianActive,
      assignmentActive: assignmentActive,
      custodySnapshotSha256: snapshotSha256,
      custodyLedgerEventCount: ledgerEventCount,
      checkedAt: checkedAt.toUtc(),
      statusSha256: statusSha256,
    );
  }

  final String organizationId;
  final String technicianId;
  final String assignmentId;
  final String protocolDigest;
  final bool partnerActive;
  final bool technicianActive;
  final bool assignmentActive;
  final String custodySnapshotSha256;
  final int custodyLedgerEventCount;
  final DateTime checkedAt;
  final String statusSha256;

  bool get active => partnerActive && technicianActive && assignmentActive;
  bool get revoked => !active;

  void validateBinding({
    required String technicianId,
    required String assignmentId,
    required String protocolDigest,
  }) {
    if (this.technicianId != technicianId ||
        this.assignmentId != assignmentId ||
        this.protocolDigest != protocolDigest) {
      throw const FormatException('authority_status_binding_mismatch');
    }
  }
}

class UploadSession {
  const UploadSession({
    required this.sessionId,
    required this.evidenceId,
    required this.nextChunkIndex,
    required this.chunkCount,
    required this.expiresAt,
  });

  factory UploadSession.fromJson(Map<String, Object?> json) {
    if (json['schema'] != 'musitu.forge.custody_upload_session.v1') {
      throw const FormatException('upload_session_schema_invalid');
    }
    final session = UploadSession(
      sessionId: (json['session_id'] ?? '').toString(),
      evidenceId: (json['evidence_id'] ?? '').toString(),
      nextChunkIndex: _int(json['next_chunk_index']),
      chunkCount: _int(json['chunk_count']),
      expiresAt: (json['expires_at'] ?? '').toString(),
    );
    session.validate();
    return session;
  }

  final String sessionId;
  final String evidenceId;
  final int nextChunkIndex;
  final int chunkCount;
  final String expiresAt;

  void validate() {
    if (sessionId.trim().isEmpty || evidenceId.trim().isEmpty) {
      throw const FormatException('upload_session_identity_invalid');
    }
    if (chunkCount <= 0 || nextChunkIndex < 0 || nextChunkIndex > chunkCount) {
      throw const FormatException('upload_session_cursor_invalid');
    }
    final parsed = DateTime.tryParse(expiresAt);
    if (parsed == null || !expiresAt.contains(RegExp(r'(Z|[+-]\d\d:\d\d)$'))) {
      throw const FormatException('upload_session_expiry_invalid');
    }
  }
}

class SignedCustodyReceipt {
  const SignedCustodyReceipt({required this.receipt, required this.signature});

  final Map<String, Object?> receipt;
  final Map<String, Object?> signature;

  void validateBinding({
    required String evidenceId,
    required String assetSha256,
    required String envelopeSha256,
    required String manifestSha256,
  }) {
    if (receipt['schema'] != 'musitu.forge.custody_receipt.v1') {
      throw const FormatException('custody_receipt_schema_invalid');
    }
    if (receipt['custody_status'] != 'SERVER_SEALED') {
      throw const FormatException('custody_receipt_not_sealed');
    }
    if (receipt['evidence_id'] != evidenceId ||
        receipt['asset_sha256'] != assetSha256 ||
        receipt['envelope_sha256'] != envelopeSha256 ||
        receipt['manifest_sha256'] != manifestSha256) {
      throw const FormatException('custody_receipt_binding_mismatch');
    }
    final committedAt = (receipt['committed_at'] ?? '').toString();
    final time = DateTime.tryParse(committedAt);
    if (time == null || !committedAt.contains(RegExp(r'(Z|[+-]\d\d:\d\d)$'))) {
      throw const FormatException('custody_receipt_time_invalid');
    }
    if ((receipt['receipt_id'] ?? '').toString().trim().isEmpty) {
      throw const FormatException('custody_receipt_id_required');
    }
  }

  Map<String, Object?> toJson() => {
        'schema': 'musitu.forge.signed_custody_receipt.v1',
        'receipt': receipt,
        'signature': signature,
      };
}

class ForgeApiException implements Exception {
  const ForgeApiException({required this.statusCode, required this.body});

  final int statusCode;
  final String body;

  bool get retryable => statusCode == 408 ||
      statusCode == 425 ||
      statusCode == 429 ||
      statusCode >= 500;

  @override
  String toString() => 'ForgeApiException($statusCode)';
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

bool _bool(Object? value, String error) {
  if (value is bool) return value;
  throw FormatException(error);
}

void _requireSha256(String value, String error) {
  if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(value)) throw FormatException(error);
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
