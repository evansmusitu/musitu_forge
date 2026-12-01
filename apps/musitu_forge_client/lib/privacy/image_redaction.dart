import 'dart:math' as math;
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:image/image.dart' as image;

class NormalizedRedactionRect {
  const NormalizedRedactionRect({
    required this.left,
    required this.top,
    required this.right,
    required this.bottom,
  });

  factory NormalizedRedactionRect.fromJson(Map<String, Object?> json) {
    final rect = NormalizedRedactionRect(
      left: _double(json['left']),
      top: _double(json['top']),
      right: _double(json['right']),
      bottom: _double(json['bottom']),
    );
    rect.validate();
    return rect;
  }

  final double left;
  final double top;
  final double right;
  final double bottom;

  void validate() {
    final values = [left, top, right, bottom];
    if (values.any((value) => !value.isFinite || value < 0 || value > 1)) {
      throw const FormatException('redaction_rect_out_of_bounds');
    }
    if (right <= left || bottom <= top) {
      throw const FormatException('redaction_rect_empty');
    }
  }

  Map<String, Object?> toJson() => {
        'left': left,
        'top': top,
        'right': right,
        'bottom': bottom,
      };
}

class ImageRedactionResult {
  const ImageRedactionResult({
    required this.bytes,
    required this.width,
    required this.height,
    required this.sourceSha256,
    required this.sanitizedSha256,
    required this.rectangles,
  });

  final Uint8List bytes;
  final int width;
  final int height;
  final String sourceSha256;
  final String sanitizedSha256;
  final List<NormalizedRedactionRect> rectangles;

  Map<String, Object?> privacyManifest({required String reviewedAt}) => {
        'schema': 'musitu.forge.client_privacy_review.v1',
        'reviewed_at': reviewedAt,
        'human_review_confirmed': true,
        'metadata_reencoded': true,
        'pixel_redaction_applied': rectangles.isNotEmpty,
        'source_sha256': sourceSha256,
        'sanitized_sha256': sanitizedSha256,
        'redaction_rectangles': rectangles.map((rect) => rect.toJson()).toList(),
      };
}

/// Deterministic manual redaction primitive for still images.
///
/// The source image is decoded, orientation is baked, and fresh RGBA pixel
/// bytes are used to construct a new image before redaction. This deliberately
/// avoids carrying source EXIF/ICC/text metadata into the sanitized JPEG.
class ImagePrivacyRedactor {
  const ImagePrivacyRedactor({this.jpegQuality = 95});

  final int jpegQuality;

  ImageRedactionResult sanitize({
    required Uint8List sourceBytes,
    List<NormalizedRedactionRect> rectangles = const [],
  }) {
    if (sourceBytes.isEmpty) throw const FormatException('privacy_source_empty');
    if (jpegQuality < 1 || jpegQuality > 100) {
      throw const FormatException('privacy_jpeg_quality_invalid');
    }
    for (final rect in rectangles) {
      rect.validate();
    }

    final decoded = image.decodeImage(sourceBytes);
    if (decoded == null) {
      throw const FormatException('privacy_image_format_unsupported');
    }
    final oriented = image.bakeOrientation(decoded);
    if (oriented.width <= 0 || oriented.height <= 0) {
      throw const FormatException('privacy_image_dimensions_invalid');
    }

    final rgba = oriented.getBytes(order: image.ChannelOrder.rgba);
    final sanitized = image.Image.fromBytes(
      width: oriented.width,
      height: oriented.height,
      bytes: Uint8List.fromList(rgba).buffer,
      numChannels: 4,
      order: image.ChannelOrder.rgba,
    );

    final black = image.ColorRgba8(0, 0, 0, 255);
    for (final rect in rectangles) {
      final x1 = _start(rect.left, sanitized.width);
      final y1 = _start(rect.top, sanitized.height);
      final x2 = _end(rect.right, sanitized.width);
      final y2 = _end(rect.bottom, sanitized.height);
      image.fillRect(
        sanitized,
        x1: x1,
        y1: y1,
        x2: x2,
        y2: y2,
        color: black,
        alphaBlend: false,
      );
    }

    final output = image.encodeJpg(sanitized, quality: jpegQuality);
    return ImageRedactionResult(
      bytes: output,
      width: sanitized.width,
      height: sanitized.height,
      sourceSha256: sha256.convert(sourceBytes).toString(),
      sanitizedSha256: sha256.convert(output).toString(),
      rectangles: List.unmodifiable(rectangles),
    );
  }

  static int _start(double normalized, int dimension) =>
      math.min(dimension - 1, math.max(0, (normalized * dimension).floor()));

  static int _end(double normalized, int dimension) => math.min(
        dimension - 1,
        math.max(0, (normalized * dimension).ceil() - 1),
      );
}

double _double(Object? value) {
  if (value is double) return value;
  if (value is num) return value.toDouble();
  return double.parse(value.toString());
}
