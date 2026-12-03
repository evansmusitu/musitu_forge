import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as image;

import 'package:musitu_forge_client/privacy/image_redaction.dart';

void main() {
  test('sanitizer re-encodes and burns manual redaction rectangles', () {
    final source = image.Image(width: 20, height: 20)
      ..clear(image.ColorRgb8(255, 255, 255));
    final sourceBytes = image.encodePng(source);
    const rect = NormalizedRedactionRect(
      left: 0.25,
      top: 0.25,
      right: 0.75,
      bottom: 0.75,
    );

    final result = const ImagePrivacyRedactor().sanitize(
      sourceBytes: sourceBytes,
      rectangles: const [rect],
    );

    expect(result.sourceSha256, isNot(result.sanitizedSha256));
    expect(result.rectangles, hasLength(1));
    final decoded = image.decodeJpg(result.bytes);
    expect(decoded, isNotNull);
    final center = decoded!.getPixel(10, 10);
    final corner = decoded.getPixel(1, 1);
    expect(center.r, lessThan(30));
    expect(center.g, lessThan(30));
    expect(center.b, lessThan(30));
    expect(corner.r, greaterThan(200));
    expect(corner.g, greaterThan(200));
    expect(corner.b, greaterThan(200));
  });

  test('redaction rectangles fail closed outside normalized image bounds', () {
    const invalid = NormalizedRedactionRect(
      left: -0.1,
      top: 0,
      right: 0.5,
      bottom: 0.5,
    );
    expect(invalid.validate, throwsFormatException);
  });
}
