import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import 'package:musitu_forge_client/domain/field_custody_contract.dart';

void main() {
  test('full-clip video review method is the server-pinned value', () {
    expect(
      ForgeFieldProtocol.fullClipVideoReviewMethod,
      'HUMAN_FULL_CLIP_CONFIRMATION',
    );
  });

  test('server derivation adapter and client agree on the review method', () {
    final adapter = File('../musitu_forge_custody_server/video_derivation_v2.py');
    if (!adapter.existsSync()) {
      markTestSkipped('custody server source is not next to the client');
      return;
    }
    expect(
      adapter.readAsStringSync(),
      contains(
        'privacy.get("review_method") != '
        '"${ForgeFieldProtocol.fullClipVideoReviewMethod}"',
      ),
    );
  });

  test('client privacy review dialog emits the shared review method', () {
    final dialog = File('lib/privacy/media_privacy_review.dart');
    expect(
      dialog.readAsStringSync(),
      contains("'review_method': ForgeFieldProtocol.fullClipVideoReviewMethod"),
    );
  });
}
