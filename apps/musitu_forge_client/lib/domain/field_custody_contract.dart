import 'dart:convert';

import 'package:crypto/crypto.dart';

/// Exact client-side projection of the qualified V9 field-pilot custody model.
///
/// This file does not grant enrollment or custody. It only validates that a
/// locally loaded authority/assignment is structurally compatible with V9.
class ForgeFieldProtocol {
  const ForgeFieldProtocol._();

  static const id = 'forge1-energy-field-pilot';
  static const version = '1';
  static const digest =
      'c9fe2c0dcbc51ed7329aeea8b8d9985c0ccfc70123ac181c755285f1a0fbf3de';
  static const minimumFaultDurationSeconds = 10.0;
  static const minimumPostRepairVerificationSeconds = 30.0;

  /// The only video review method the server's qualified derivation adapter
  /// accepts (apps/musitu_forge_custody_server/video_derivation_v2.py, pinned
  /// sha256 2b72d255…). The in-memory full-clip playback review satisfies it;
  /// its stronger playback evidence travels in the full_clip_* fields.
  static const fullClipVideoReviewMethod = 'HUMAN_FULL_CLIP_CONFIRMATION';

  static const requirements = <CaptureRequirement>[
    CaptureRequirement(
      id: 'healthy-full',
      phase: 'healthy',
      view: 'full_equipment',
      mediaKind: 'image',
      description: 'Full equipment and surrounding installation before fault work.',
    ),
    CaptureRequirement(
      id: 'healthy-label',
      phase: 'healthy',
      view: 'label_closeup',
      mediaKind: 'image',
      description: 'Readable make/model/serial label.',
    ),
    CaptureRequirement(
      id: 'healthy-display',
      phase: 'healthy',
      view: 'display_closeup',
      mediaKind: 'image',
      description: 'Normal display/LED state before intervention.',
    ),
    CaptureRequirement(
      id: 'fault-video',
      phase: 'fault',
      view: 'fault_walkaround',
      mediaKind: 'video_frame',
      minimumAssets: 4,
      minimumSeconds: 10,
      description: 'Continuous real phone video covering the fault state.',
    ),
    CaptureRequirement(
      id: 'fault-display',
      phase: 'fault',
      view: 'display_closeup',
      mediaKind: 'image',
      description: 'Fault code/LED/display close-up.',
    ),
    CaptureRequirement(
      id: 'fault-terminals',
      phase: 'fault',
      view: 'terminals',
      mediaKind: 'image',
      mandatory: false,
      requiresQualifiedTechnician: true,
      requiresDeenergizedConfirmation: true,
      description:
          'Optional terminal/wiring evidence only when diagnostically necessary, qualified, and safely deenergized.',
    ),
    CaptureRequirement(
      id: 'intervention',
      phase: 'intervention',
      view: 'repair_step',
      mediaKind: 'video_frame',
      minimumAssets: 2,
      requiresQualifiedTechnician: true,
      description: 'Evidence of the repair action without requiring unsafe energized exposure.',
    ),
    CaptureRequirement(
      id: 'post-display',
      phase: 'post_repair',
      view: 'display_closeup',
      mediaKind: 'image',
      description: 'Same display/LED state after repair.',
    ),
    CaptureRequirement(
      id: 'post-full',
      phase: 'post_repair',
      view: 'full_equipment',
      mediaKind: 'image',
      description: 'Full installation after repair.',
    ),
    CaptureRequirement(
      id: 'verify-video',
      phase: 'verification',
      view: 'verification_run',
      mediaKind: 'video_frame',
      minimumAssets: 4,
      minimumSeconds: 30,
      description: 'Post-repair operating evidence long enough to detect immediate recurrence.',
    ),
  ];
}

class CaptureRequirement {
  const CaptureRequirement({
    required this.id,
    required this.phase,
    required this.view,
    required this.mediaKind,
    required this.description,
    this.minimumAssets = 1,
    this.minimumSeconds = 0,
    this.mandatory = true,
    this.requiresQualifiedTechnician = false,
    this.requiresDeenergizedConfirmation = false,
  });

  final String id;
  final String phase;
  final String view;
  final String mediaKind;
  final int minimumAssets;
  final double minimumSeconds;
  final bool mandatory;
  final bool requiresQualifiedTechnician;
  final bool requiresDeenergizedConfirmation;
  final String description;
}

class CaptureAssignment {
  const CaptureAssignment({
    required this.assignmentId,
    required this.organizationId,
    required this.technicianId,
    required this.siteId,
    required this.equipmentInstanceId,
    required this.manufacturer,
    required this.model,
    required this.protocolDigest,
    required this.assignedAt,
    this.faultEpisodeRequested = true,
    this.temporalSequenceRequested = true,
  });

  factory CaptureAssignment.fromJson(Map<String, Object?> json) {
    String text(String key) => (json[key] ?? '').toString().trim();
    bool flag(String key, bool fallback) {
      final value = json[key];
      return value is bool ? value : fallback;
    }

    final assignment = CaptureAssignment(
      assignmentId: text('assignment_id'),
      organizationId: text('organization_id'),
      technicianId: text('technician_id'),
      siteId: text('site_id'),
      equipmentInstanceId: text('equipment_instance_id'),
      manufacturer: text('manufacturer'),
      model: text('model'),
      protocolDigest: text('protocol_digest').toLowerCase(),
      assignedAt: text('assigned_at'),
      faultEpisodeRequested: flag('fault_episode_requested', true),
      temporalSequenceRequested: flag('temporal_sequence_requested', true),
    );
    assignment.validate();
    return assignment;
  }

  final String assignmentId;
  final String organizationId;
  final String technicianId;
  final String siteId;
  final String equipmentInstanceId;
  final String manufacturer;
  final String model;
  final String protocolDigest;
  final String assignedAt;
  final bool faultEpisodeRequested;
  final bool temporalSequenceRequested;

  void validate() {
    final required = <String, String>{
      'assignment_id': assignmentId,
      'organization_id': organizationId,
      'technician_id': technicianId,
      'site_id': siteId,
      'equipment_instance_id': equipmentInstanceId,
      'manufacturer': manufacturer,
      'model': model,
      'protocol_digest': protocolDigest,
      'assigned_at': assignedAt,
    };
    for (final entry in required.entries) {
      if (entry.value.trim().isEmpty) {
        throw FormatException('${entry.key}_required');
      }
    }
    if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(protocolDigest)) {
      throw const FormatException('protocol_digest_invalid');
    }
    if (protocolDigest != ForgeFieldProtocol.digest) {
      throw const FormatException('capture_assignment_protocol_mismatch');
    }
    final time = DateTime.tryParse(assignedAt);
    if (time == null || !assignedAt.contains(RegExp(r'(Z|[+-]\d\d:\d\d)$'))) {
      throw const FormatException('assigned_at_timezone_required');
    }
  }

  Map<String, Object> toJson() => {
        'assignment_id': assignmentId,
        'organization_id': organizationId,
        'technician_id': technicianId,
        'site_id': siteId,
        'equipment_instance_id': equipmentInstanceId,
        'manufacturer': manufacturer,
        'model': model,
        'protocol_digest': protocolDigest,
        'assigned_at': assignedAt,
        'fault_episode_requested': faultEpisodeRequested,
        'temporal_sequence_requested': temporalSequenceRequested,
      };
}

class LocalEvidenceCandidate {
  const LocalEvidenceCandidate({
    required this.evidenceId,
    required this.assignment,
    required this.assetSha256,
    required this.byteLength,
    required this.originalName,
    required this.mediaKind,
    required this.phase,
    required this.view,
    required this.capturedAt,
    required this.permissionConfirmed,
    required this.safetyConfirmed,
    this.qualifiedTechnicianConfirmed = false,
    this.deenergizedConfirmed = false,
  });

  final String evidenceId;
  final CaptureAssignment assignment;
  final String assetSha256;
  final int byteLength;
  final String originalName;
  final String mediaKind;
  final String phase;
  final String view;
  final String capturedAt;
  final bool permissionConfirmed;
  final bool safetyConfirmed;
  final bool qualifiedTechnicianConfirmed;
  final bool deenergizedConfirmed;

  CaptureRequirement get requirement => ForgeFieldProtocol.requirements.firstWhere(
        (item) => item.phase == phase && item.view == view,
        orElse: () => throw const FormatException('capture_requirement_unknown'),
      );

  void validate() {
    assignment.validate();
    if (!RegExp(r'^[a-f0-9]{64}$').hasMatch(assetSha256)) {
      throw const FormatException('asset_sha256_invalid');
    }
    if (byteLength <= 0) throw const FormatException('asset_empty');
    if (!permissionConfirmed) throw const FormatException('capture_permission_required');
    if (!safetyConfirmed) throw const FormatException('safety_confirmation_required');
    final req = requirement;
    if (req.requiresQualifiedTechnician && !qualifiedTechnicianConfirmed) {
      throw const FormatException('qualified_technician_confirmation_required');
    }
    if (req.requiresDeenergizedConfirmation && !deenergizedConfirmed) {
      throw const FormatException('deenergized_confirmation_required');
    }
    if (mediaKind != 'image' && mediaKind != 'video_frame' && mediaKind != 'video') {
      throw const FormatException('media_kind_invalid');
    }
  }

  Map<String, Object> canonicalPayload() {
    validate();
    return {
      'schema': 'musitu.forge.client.local_evidence_candidate.v1',
      'custody_status': 'LOCAL_UNSEALED',
      'evidence_id': evidenceId,
      'assignment': assignment.toJson(),
      'asset_sha256': assetSha256,
      'byte_length': byteLength,
      'original_name': originalName,
      'media_kind': mediaKind,
      'phase': phase,
      'view': view,
      'captured_at': capturedAt,
      'permission_confirmed': permissionConfirmed,
      'safety_confirmed': safetyConfirmed,
      'qualified_technician_confirmed': qualifiedTechnicianConfirmed,
      'deenergized_confirmed': deenergizedConfirmed,
    };
  }

  String envelopeSha256() {
    final canonical = _canonicalJson(canonicalPayload());
    return sha256.convert(utf8.encode(canonical)).toString();
  }
}

String _canonicalJson(Object? value) {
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
