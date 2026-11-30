import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

abstract class QueueKeyProvider {
  Future<SecretKey> queueKey();
}

class DeviceApiSession {
  const DeviceApiSession({
    required this.accessToken,
    required this.technicianId,
    required this.expiresAt,
  });

  final String accessToken;
  final String technicianId;
  final DateTime expiresAt;
}

/// Device-local secret custody for the FORGE client.
///
/// No production publisher/signing key is ever created or stored here. This
/// store is limited to a device-local queue encryption key and a short-lived
/// API access session provisioned by an external authenticated authority.
class DeviceSecrets implements QueueKeyProvider {
  DeviceSecrets({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();

  static const _queueKeyName = 'musitu.forge.queue.aes256.v1';
  static const _accessSessionName = 'musitu.forge.api.session.v1';

  final FlutterSecureStorage _storage;
  final AesGcm _cipher = AesGcm.with256bits();

  @override
  Future<SecretKey> queueKey() async {
    final encoded = await _storage.read(key: _queueKeyName);
    if (encoded != null && encoded.isNotEmpty) {
      final bytes = base64Url.decode(encoded);
      if (bytes.length != 32) {
        throw StateError('device_queue_key_invalid_length');
      }
      return _cipher.newSecretKeyFromBytes(bytes);
    }

    final generated = await _cipher.newSecretKey();
    final bytes = await generated.extractBytes();
    if (bytes.length != 32) {
      throw StateError('device_queue_key_generation_failed');
    }
    await _storage.write(key: _queueKeyName, value: base64UrlEncode(bytes));
    return _cipher.newSecretKeyFromBytes(bytes);
  }

  Future<void> saveSession({
    required String accessToken,
    required String technicianId,
    required DateTime expiresAt,
  }) async {
    final token = accessToken.trim();
    final technician = technicianId.trim();
    if (token.isEmpty) {
      throw const FormatException('access_token_required');
    }
    if (technician.isEmpty || technician.length > 128) {
      throw const FormatException('technician_id_invalid');
    }
    final expiresUtc = expiresAt.toUtc();
    if (!expiresUtc.isAfter(DateTime.now().toUtc())) {
      throw const FormatException('access_token_expired');
    }
    await _storage.write(
      key: _accessSessionName,
      value: jsonEncode({
        'schema': 'musitu.forge.device_secure_session.v1',
        'access_token': token,
        'technician_id': technician,
        'expires_at': expiresUtc.toIso8601String(),
      }),
    );
  }

  Future<DeviceApiSession> requireSession({
    Duration minimumRemaining = const Duration(minutes: 1),
  }) async {
    final raw = await _storage.read(key: _accessSessionName);
    if (raw == null || raw.isEmpty) {
      throw StateError('authenticated_session_required');
    }
    final decoded = jsonDecode(raw);
    if (decoded is! Map ||
        decoded['schema'] != 'musitu.forge.device_secure_session.v1') {
      // Legacy sessions intentionally fail closed because they did not bind the
      // bearer token to the externally authenticated technician identity.
      throw StateError('authenticated_session_reactivation_required');
    }
    final token = (decoded['access_token'] ?? '').toString().trim();
    final technician = (decoded['technician_id'] ?? '').toString().trim();
    final expires = DateTime.tryParse((decoded['expires_at'] ?? '').toString());
    if (token.isEmpty || technician.isEmpty || expires == null) {
      throw StateError('authenticated_session_invalid');
    }
    final cutoff = DateTime.now().toUtc().add(minimumRemaining);
    if (!expires.toUtc().isAfter(cutoff)) {
      throw StateError('authenticated_session_expired');
    }
    return DeviceApiSession(
      accessToken: token,
      technicianId: technician,
      expiresAt: expires.toUtc(),
    );
  }

  Future<String> requireAccessToken({
    Duration minimumRemaining = const Duration(minutes: 1),
  }) async =>
      (await requireSession(minimumRemaining: minimumRemaining)).accessToken;

  Future<void> clearAccessToken() => _storage.delete(key: _accessSessionName);
}
