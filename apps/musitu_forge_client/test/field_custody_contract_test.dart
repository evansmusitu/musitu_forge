import 'package:flutter_test/flutter_test.dart';
import 'package:musitu_forge_client/domain/field_custody_contract.dart';

void main() {
  final zeros64 = List.filled(64, '0').join();
  final a64 = List.filled(64, 'a').join();
  final b64 = List.filled(64, 'b').join();

  const assignmentJson = <String, Object>{
    'assignment_id': 'assignment-001',
    'organization_id': 'org-001',
    'technician_id': 'tech-001',
    'site_id': 'site-001',
    'equipment_instance_id': 'equipment-001',
    'manufacturer': 'Victron',
    'model': 'Quattro-48-5000',
    'protocol_digest': ForgeFieldProtocol.digest,
    'assigned_at': '2026-09-12T06:30:00Z',
    'fault_episode_requested': true,
    'temporal_sequence_requested': true,
  };

  test('accepts an assignment bound to the exact V9 protocol digest', () {
    final assignment = CaptureAssignment.fromJson(assignmentJson);
    expect(assignment.protocolDigest, ForgeFieldProtocol.digest);
    expect(assignment.organizationId, 'org-001');
  });

  test('fails closed on a protocol mismatch', () {
    expect(
      () => CaptureAssignment.fromJson({
        ...assignmentJson,
        'protocol_digest': zeros64,
      }),
      throwsFormatException,
    );
  });

  test('terminal evidence requires qualification and deenergized confirmation', () {
    final assignment = CaptureAssignment.fromJson(assignmentJson);
    final candidate = LocalEvidenceCandidate(
      evidenceId: 'evidence-001',
      assignment: assignment,
      assetSha256: a64,
      byteLength: 128,
      originalName: 'terminals.jpg',
      mediaKind: 'image',
      phase: 'fault',
      view: 'terminals',
      capturedAt: '2026-09-12T06:31:00Z',
      permissionConfirmed: true,
      safetyConfirmed: true,
      qualifiedTechnicianConfirmed: true,
      deenergizedConfirmed: false,
    );

    expect(candidate.validate, throwsFormatException);
  });

  test('local envelope stays explicitly unsealed and has a stable digest', () {
    final assignment = CaptureAssignment.fromJson(assignmentJson);
    final candidate = LocalEvidenceCandidate(
      evidenceId: 'evidence-002',
      assignment: assignment,
      assetSha256: b64,
      byteLength: 256,
      originalName: 'label.jpg',
      mediaKind: 'image',
      phase: 'healthy',
      view: 'label_closeup',
      capturedAt: '2026-09-12T06:32:00Z',
      permissionConfirmed: true,
      safetyConfirmed: true,
    );

    final payload = candidate.canonicalPayload();
    expect(payload['custody_status'], 'LOCAL_UNSEALED');
    expect(candidate.envelopeSha256(), hasLength(64));
  });
}
