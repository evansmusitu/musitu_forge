import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:musitu_forge_client/domain/field_custody_contract.dart';
import 'package:musitu_forge_client/network/custody_api.dart';
import 'package:musitu_forge_client/network/device_activation.dart';
import 'package:musitu_forge_client/security/device_secrets.dart';

class _FakeSecrets extends DeviceSecrets {
  _FakeSecrets(this.session, {this.expired = false});

  DeviceApiSession? session;
  final bool expired;
  bool cleared = false;

  @override
  Future<DeviceApiSession> requireSession({
    Duration minimumRemaining = const Duration(minutes: 1),
  }) async {
    if (expired) {
      throw StateError('authenticated_session_expired');
    }
    final value = session;
    if (value == null) {
      throw StateError('authenticated_session_required');
    }
    return value;
  }

  @override
  Future<void> clearAccessToken() async {
    cleared = true;
    session = null;
  }
}

ForgeApiConfig _config() {
  final key = base64Encode(List<int>.filled(32, 7));
  return ForgeApiConfig(
    baseUrl: 'https://forge.mftintelligence.com',
    assignmentAuthorityKeyId: 'assignment-test',
    assignmentAuthorityPublicKeyBase64: key,
    receiptAuthorityKeyId: 'receipt-test',
    receiptAuthorityPublicKeyBase64: key,
  );
}

DeviceApiSession _session() => DeviceApiSession(
      accessToken: 'test-bearer-token-abcdefghijklmnopqrstuvwxyz0123456789',
      technicianId: 'tech-1',
      expiresAt: DateTime.now().toUtc().add(const Duration(hours: 1)),
    );

void main() {
  test('confirmed remote revocation clears only the local API session', () async {
    final secrets = _FakeSecrets(_session());
    late http.Request observed;
    final client = MockClient((request) async {
      observed = request;
      return http.Response('', 204);
    });
    final activation = DeviceActivationClient(
      config: _config(),
      secrets: secrets,
      client: client,
    );

    await activation.revokeCurrentSession();

    expect(observed.method, 'POST');
    expect(observed.url.toString(),
        'https://forge.mftintelligence.com/v1/device/session/revoke');
    expect(observed.headers['Authorization'],
        'Bearer test-bearer-token-abcdefghijklmnopqrstuvwxyz0123456789');
    expect(observed.headers['X-MUSITU-Client-Protocol'],
        ForgeFieldProtocol.digest);
    expect(secrets.cleared, isTrue);
    expect(secrets.session, isNull);
  });

  test('failed remote revocation retains bearer for a safe retry', () async {
    final secrets = _FakeSecrets(_session());
    final client = MockClient((request) async => http.Response(
          jsonEncode({
            'schema': 'musitu.forge.api_error.v1',
            'error': 'temporary_failure',
          }),
          503,
        ));
    final activation = DeviceActivationClient(
      config: _config(),
      secrets: secrets,
      client: client,
    );

    await expectLater(
      activation.revokeCurrentSession(),
      throwsA(isA<ForgeApiException>()),
    );

    expect(secrets.cleared, isFalse);
    expect(secrets.session, isNotNull);
  });

  test('already-expired local bearer is cleared without a network request', () async {
    final secrets = _FakeSecrets(_session(), expired: true);
    var networkCalls = 0;
    final client = MockClient((request) async {
      networkCalls += 1;
      return http.Response('', 500);
    });
    final activation = DeviceActivationClient(
      config: _config(),
      secrets: secrets,
      client: client,
    );

    await activation.revokeCurrentSession();

    expect(networkCalls, 0);
    expect(secrets.cleared, isTrue);
    expect(secrets.session, isNull);
  });
}
