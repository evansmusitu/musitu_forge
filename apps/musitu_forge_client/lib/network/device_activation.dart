import 'dart:convert';

import 'package:http/http.dart' as http;

import '../domain/field_custody_contract.dart';
import '../security/device_secrets.dart';
import 'custody_api.dart';

/// Exchanges a high-entropy, short-lived one-time activation code for a scoped
/// device API session. The activation code itself is never persisted.
class DeviceActivationClient {
  DeviceActivationClient({
    required this.config,
    required DeviceSecrets secrets,
    http.Client? client,
  })  : _secrets = secrets,
        _client = client ?? http.Client();

  final ForgeApiConfig config;
  final DeviceSecrets _secrets;
  final http.Client _client;

  void close() => _client.close();

  Future<DeviceActivationResult> activate({
    required String activationCode,
    required String deviceLabel,
  }) async {
    final code = activationCode.trim();
    if (code.length < 24 || code.length > 256) {
      throw const FormatException('activation_code_invalid');
    }
    final label = deviceLabel.trim();
    if (label.isEmpty || label.length > 120) {
      throw const FormatException('device_label_invalid');
    }

    final response = await _client.post(
      config.baseUri.resolve('/v1/device/session'),
      headers: {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        'X-MUSITU-Client-Protocol': ForgeFieldProtocol.digest,
      },
      body: jsonEncode({
        'schema': 'musitu.forge.device_activation_request.v1',
        'activation_code': code,
        'device_label': label,
        'protocol_digest': ForgeFieldProtocol.digest,
      }),
    );
    if (response.statusCode != 201) {
      throw ForgeApiException(
        statusCode: response.statusCode,
        body: response.body,
      );
    }
    final decoded = jsonDecode(response.body);
    if (decoded is! Map || decoded['schema'] != 'musitu.forge.device_session.v1') {
      throw const FormatException('device_session_response_invalid');
    }
    final accessToken = (decoded['access_token'] ?? '').toString().trim();
    final technicianId = (decoded['technician_id'] ?? '').toString().trim();
    final expiresRaw = (decoded['expires_at'] ?? '').toString();
    final expiresAt = DateTime.tryParse(expiresRaw);
    if (accessToken.isEmpty || technicianId.isEmpty || expiresAt == null) {
      throw const FormatException('device_session_response_incomplete');
    }
    if (!expiresRaw.contains(RegExp(r'(Z|[+-]\d\d:\d\d)$'))) {
      throw const FormatException('device_session_expiry_timezone_required');
    }
    if (!expiresAt.toUtc().isAfter(DateTime.now().toUtc())) {
      throw const FormatException('device_session_already_expired');
    }
    await _secrets.saveSession(
      accessToken: accessToken,
      technicianId: technicianId,
      expiresAt: expiresAt,
    );
    return DeviceActivationResult(
      technicianId: technicianId,
      expiresAt: expiresAt.toUtc(),
    );
  }

  /// Revoke exactly the currently stored device bearer before deleting it.
  ///
  /// This is deliberately remote-first for a still-valid bearer. If the
  /// backend cannot confirm revocation, the local bearer remains available so
  /// the operation can be retried; silently deleting it would prevent the
  /// device from revoking a potentially stolen copy. A bearer already expired
  /// according to its signed local session metadata is already unusable by the
  /// server and is therefore cleared locally without a pointless network call.
  /// Encrypted evidence and its queue key are never touched by this method.
  Future<void> revokeCurrentSession() async {
    late final DeviceApiSession session;
    try {
      session = await _secrets.requireSession(
        minimumRemaining: Duration.zero,
      );
    } on StateError catch (error) {
      if (error.message == 'authenticated_session_expired') {
        await _secrets.clearAccessToken();
        return;
      }
      rethrow;
    }
    final response = await _client.post(
      config.baseUri.resolve('/v1/device/session/revoke'),
      headers: {
        'Accept': 'application/json',
        'Authorization': 'Bearer ${session.accessToken}',
        'X-MUSITU-Client-Protocol': ForgeFieldProtocol.digest,
      },
    );
    if (response.statusCode != 204) {
      throw ForgeApiException(
        statusCode: response.statusCode,
        body: response.body,
      );
    }
    await _secrets.clearAccessToken();
  }
}

class DeviceActivationResult {
  const DeviceActivationResult({
    required this.technicianId,
    required this.expiresAt,
  });

  final String technicianId;
  final DateTime expiresAt;
}
