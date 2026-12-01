import 'dart:convert';

import 'package:crypto/crypto.dart';

import 'field_custody_contract.dart';

class VideoSequencePlan {
  const VideoSequencePlan._(this.payload);

  final Map<String, Object?> payload;

  /// V9 intervention requires two video frames but deliberately defines no
  /// minimum temporal duration. The transport still needs a positive sampling
  /// interval, so zero-duration protocol requirements receive only this tiny
  /// derivation floor. Positive V9 protocol minima remain byte-for-byte
  /// unchanged in the plan representation.
  static const zeroDurationDerivationFloorSeconds = 0.1;

  factory VideoSequencePlan.forRequirement(CaptureRequirement requirement) {
    if (requirement.mediaKind != 'video_frame' || requirement.minimumAssets <= 0) {
      throw const FormatException('video_sequence_requirement_invalid');
    }
    final count = requirement.minimumAssets;
    final protocolMinimum = requirement.minimumSeconds;
    if (!protocolMinimum.isFinite || protocolMinimum < 0) {
      throw const FormatException('video_sequence_requirement_invalid');
    }
    final minimum = protocolMinimum > 0
        ? protocolMinimum
        : zeroDurationDerivationFloorSeconds;
    // Offsets are quantised to whole microseconds so they serialise as the
    // exact protocol decimals (0.075, not 0.07500000000000001). Every
    // positive-duration legacy offset is already a whole number of
    // microseconds, so those plans are byte-for-byte unchanged.
    final offsets = List<double>.generate(
      count,
      (index) => (minimum * (index + 0.5) / count * 1e6).round() / 1e6,
      growable: false,
    );
    final unsigned = <String, Object?>{
      'schema': 'musitu.forge.video_sequence_plan.v1',
      'protocol_digest': ForgeFieldProtocol.digest,
      'phase': requirement.phase,
      'view': requirement.view,
      'source_media_kind': 'video',
      'derived_media_kind': 'video_frame',
      'derivation_status': 'SERVER_DERIVATION_REQUIRED',
      'required_frame_count': count,
      'minimum_duration_seconds': minimum,
      if (protocolMinimum == 0)
        'protocol_minimum_duration_seconds': protocolMinimum,
      'sample_offsets_seconds': offsets,
      'server_must_validate_source_duration': true,
      'server_must_hash_every_derived_frame': true,
      'server_receipt_must_confirm_derivation': true,
    };
    final planSha = sha256.convert(utf8.encode(canonicalJson(unsigned))).toString();
    return VideoSequencePlan._(<String, Object?>{
      ...unsigned,
      'plan_sha256': planSha,
    });
  }

  String get sha256Digest => payload['plan_sha256']!.toString();

  static String canonicalJson(Object? value) {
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
}
