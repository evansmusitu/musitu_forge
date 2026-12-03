import 'package:flutter_test/flutter_test.dart';

import 'package:musitu_forge_client/domain/field_custody_contract.dart';
import 'package:musitu_forge_client/domain/video_sequence_plan.dart';

void main() {
  CaptureRequirement requirement(String id) =>
      ForgeFieldProtocol.requirements.firstWhere((item) => item.id == id);

  test('intervention plan supports V9 zero protocol duration without weakening frame count', () {
    final plan = VideoSequencePlan.forRequirement(requirement('intervention')).payload;
    expect(plan['phase'], 'intervention');
    expect(plan['view'], 'repair_step');
    expect(plan['required_frame_count'], 2);
    expect(plan['protocol_minimum_duration_seconds'], 0.0);
    expect(
      plan['minimum_duration_seconds'],
      VideoSequencePlan.zeroDurationDerivationFloorSeconds,
    );
    expect(plan['sample_offsets_seconds'], const [0.025, 0.075]);
    expect(plan['plan_sha256'].toString(), hasLength(64));
  });

  test('positive-duration fault plan preserves exact legacy payload shape', () {
    final plan = VideoSequencePlan.forRequirement(requirement('fault-video')).payload;
    expect(plan['minimum_duration_seconds'], 10.0);
    expect(plan.containsKey('protocol_minimum_duration_seconds'), isFalse);
    expect(plan['sample_offsets_seconds'], const [1.25, 3.75, 6.25, 8.75]);
    expect(plan['required_frame_count'], 4);
  });

  test('positive-duration verification plan preserves exact legacy offsets', () {
    final plan = VideoSequencePlan.forRequirement(requirement('verify-video')).payload;
    expect(plan['minimum_duration_seconds'], 30.0);
    expect(plan.containsKey('protocol_minimum_duration_seconds'), isFalse);
    expect(plan['sample_offsets_seconds'], const [3.75, 11.25, 18.75, 26.25]);
    expect(plan['required_frame_count'], 4);
  });
}
