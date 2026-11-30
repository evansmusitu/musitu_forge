import 'package:flutter_test/flutter_test.dart';

import 'package:musitu_forge_client/network/custody_api.dart';
import 'package:musitu_forge_client/network/custody_sync_engine.dart';

void main() {
  ForgeApiException apiError(int statusCode, String code) => ForgeApiException(
        statusCode: statusCode,
        body: '{"schema":"musitu.forge.api_error.v1","error":"$code"}',
      );

  test('standard retryable HTTP failures remain retryable', () {
    expect(
      isRecoverableCustodyTransportFailure(apiError(425, 'video_derivation_runtime_not_qualified')),
      isTrue,
    );
    expect(
      isRecoverableCustodyTransportFailure(apiError(503, 'temporary_unavailable')),
      isTrue,
    );
  });

  test('device session lifecycle failures preserve local evidence for reauthentication', () {
    expect(
      isRecoverableCustodyTransportFailure(apiError(401, 'bearer_session_expired')),
      isTrue,
    );
    expect(
      isRecoverableCustodyTransportFailure(apiError(401, 'bearer_session_unknown')),
      isTrue,
    );
    expect(
      isRecoverableCustodyTransportFailure(apiError(401, 'bearer_token_invalid')),
      isTrue,
    );
  });

  test('expired upload session is recoverable and requires remote cursor reset', () {
    final error = apiError(401, 'upload_session_expired');
    expect(isRecoverableCustodyTransportFailure(error), isTrue);
    expect(isExpiredUploadSessionFailure(error), isTrue);
  });

  test('authority revocation remains fail closed and non-retryable', () {
    expect(
      isRecoverableCustodyTransportFailure(apiError(401, 'assignment_revoked_or_inactive')),
      isFalse,
    );
    expect(
      isRecoverableCustodyTransportFailure(apiError(401, 'bearer_technician_revoked')),
      isFalse,
    );
    expect(
      isRecoverableCustodyTransportFailure(apiError(401, 'assignment_technician_mismatch')),
      isFalse,
    );
  });

  test('malformed or unrecognized 401 does not become trusted retry state', () {
    const malformed = ForgeApiException(statusCode: 401, body: 'not-json');
    expect(custodyApiErrorCode(malformed), isNull);
    expect(isRecoverableCustodyTransportFailure(malformed), isFalse);

    final unknown = apiError(401, 'unknown_authority_failure');
    expect(isRecoverableCustodyTransportFailure(unknown), isFalse);
  });
}
