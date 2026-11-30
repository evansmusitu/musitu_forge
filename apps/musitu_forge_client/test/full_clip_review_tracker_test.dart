import 'package:flutter_test/flutter_test.dart';

import 'package:musitu_forge_client/privacy/full_clip_review_tracker.dart';

void main() {
  test('continuous playback from start reaches complete on explicit completion', () {
    final tracker = FullClipReviewTracker(
      duration: const Duration(seconds: 10),
      maximumForwardGap: const Duration(seconds: 2),
    );
    for (var second = 0; second < 10; second++) {
      tracker.observe(
        position: Duration(seconds: second),
        isPlaying: true,
      );
    }
    tracker.observe(
      position: const Duration(seconds: 10),
      isPlaying: false,
      completed: true,
    );
    expect(tracker.complete, isTrue);
    expect(tracker.coverageRatio, 1.0);
    expect(tracker.evidence()['full_clip_playback_verified'], isTrue);
  });

  test('starting near the end cannot satisfy full review', () {
    final tracker = FullClipReviewTracker(duration: const Duration(seconds: 10));
    tracker.observe(position: const Duration(seconds: 9), isPlaying: true);
    tracker.observe(
      position: const Duration(seconds: 10),
      isPlaying: false,
      completed: true,
    );
    expect(tracker.complete, isFalse);
    expect(() => tracker.evidence(), throwsStateError);
  });

  test('forward seek invalidates continuous pass', () {
    final tracker = FullClipReviewTracker(
      duration: const Duration(seconds: 12),
      maximumForwardGap: const Duration(seconds: 2),
    );
    tracker.observe(position: Duration.zero, isPlaying: true);
    tracker.observe(position: const Duration(seconds: 1), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 8), isPlaying: true);
    tracker.observe(
      position: const Duration(seconds: 12),
      isPlaying: false,
      completed: true,
    );
    expect(tracker.complete, isFalse);
    expect(tracker.discontinuities, 1);
    expect(tracker.coverageRatio, 0.0);
  });

  test('after seek reviewer can restart from beginning and complete', () {
    final tracker = FullClipReviewTracker(
      duration: const Duration(seconds: 6),
      maximumForwardGap: const Duration(seconds: 2),
    );
    tracker.observe(position: Duration.zero, isPlaying: true);
    tracker.observe(position: const Duration(seconds: 4), isPlaying: true);
    expect(tracker.discontinuities, 1);

    for (var second = 0; second < 6; second++) {
      tracker.observe(
        position: Duration(seconds: second),
        isPlaying: true,
      );
    }
    tracker.observe(
      position: const Duration(seconds: 6),
      isPlaying: false,
      completed: true,
    );
    expect(tracker.complete, isTrue);
    expect(tracker.discontinuities, 1);
  });

  test('backward replay does not create skipped coverage', () {
    final tracker = FullClipReviewTracker(
      duration: const Duration(seconds: 8),
      maximumForwardGap: const Duration(seconds: 2),
    );
    tracker.observe(position: Duration.zero, isPlaying: true);
    tracker.observe(position: const Duration(seconds: 1), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 2), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 1), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 2), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 3), isPlaying: true);
    expect(tracker.contiguousCoveredUntil, const Duration(seconds: 3));
    expect(tracker.complete, isFalse);
  });

  test('paused incremental seeks never earn review coverage', () {
    final tracker = FullClipReviewTracker(
      duration: const Duration(seconds: 10),
      maximumForwardGap: const Duration(seconds: 2),
    );
    tracker.observe(position: Duration.zero, isPlaying: true);
    tracker.observe(position: const Duration(seconds: 1), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 2), isPlaying: false);
    tracker.observe(position: const Duration(seconds: 3), isPlaying: false);
    tracker.observe(position: const Duration(seconds: 4), isPlaying: false);
    expect(tracker.contiguousCoveredUntil, const Duration(seconds: 1));
    expect(tracker.complete, isFalse);
  });

  test('paused seek to end without completed signal never completes', () {
    final tracker = FullClipReviewTracker(duration: const Duration(seconds: 5));
    tracker.observe(position: Duration.zero, isPlaying: true);
    tracker.observe(position: const Duration(seconds: 1), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 5), isPlaying: false);
    expect(tracker.complete, isFalse);
    expect(tracker.contiguousCoveredUntil, const Duration(seconds: 1));
  });

  test('explicit completed event closes only a contiguous final sampling gap', () {
    final tracker = FullClipReviewTracker(
      duration: const Duration(seconds: 5),
      maximumForwardGap: const Duration(seconds: 2),
    );
    tracker.observe(position: Duration.zero, isPlaying: true);
    tracker.observe(position: const Duration(seconds: 1), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 2), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 3), isPlaying: true);
    tracker.observe(position: const Duration(seconds: 4), isPlaying: true);
    expect(tracker.complete, isFalse);
    tracker.observe(
      position: const Duration(seconds: 5),
      isPlaying: false,
      completed: true,
    );
    expect(tracker.complete, isTrue);
  });
}
