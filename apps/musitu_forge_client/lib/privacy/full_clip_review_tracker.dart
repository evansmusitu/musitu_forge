class FullClipReviewTracker {
  FullClipReviewTracker({
    required this.duration,
    this.startTolerance = const Duration(milliseconds: 750),
    this.endTolerance = const Duration(milliseconds: 750),
    this.maximumForwardGap = const Duration(seconds: 2),
  }) {
    if (duration <= Duration.zero) {
      throw const FormatException('full_clip_duration_invalid');
    }
    if (startTolerance < Duration.zero ||
        endTolerance < Duration.zero ||
        maximumForwardGap <= Duration.zero) {
      throw const FormatException('full_clip_tracker_tolerance_invalid');
    }
  }

  final Duration duration;
  final Duration startTolerance;
  final Duration endTolerance;
  final Duration maximumForwardGap;

  Duration? _lastObserved;
  Duration _contiguousCoveredUntil = Duration.zero;
  bool _startedFromBeginning = false;
  bool _complete = false;
  int _discontinuities = 0;

  bool get complete => _complete;
  bool get startedFromBeginning => _startedFromBeginning;
  int get discontinuities => _discontinuities;
  Duration get contiguousCoveredUntil => _contiguousCoveredUntil;

  double get coverageRatio {
    if (duration.inMicroseconds <= 0) return 0;
    final value =
        _contiguousCoveredUntil.inMicroseconds / duration.inMicroseconds;
    return value.clamp(0.0, 1.0);
  }

  void reset() {
    _lastObserved = null;
    _contiguousCoveredUntil = Duration.zero;
    _startedFromBeginning = false;
    _complete = false;
    _discontinuities = 0;
  }

  void observe({
    required Duration position,
    required bool isPlaying,
    bool completed = false,
  }) {
    if (_complete) return;
    final normalized = _clampPosition(position);

    if (!_startedFromBeginning) {
      if (isPlaying && normalized <= startTolerance) {
        _startedFromBeginning = true;
        _lastObserved = normalized;
        _contiguousCoveredUntil = normalized;
      }
      return;
    }

    final previous = _lastObserved;
    if (previous == null) {
      if (isPlaying) _lastObserved = normalized;
      return;
    }

    if (!isPlaying && !completed) {
      // Paused position changes never earn review coverage. Keeping the last
      // actively played position also means a subsequent forward seek is seen
      // as a discontinuity when playback resumes.
      return;
    }

    final delta = normalized - previous;
    if (delta < Duration.zero) {
      // Replaying an already reviewed section is allowed. Coverage does not
      // advance until playback reaches the previous contiguous frontier.
      if (isPlaying) _lastObserved = normalized;
      return;
    }

    if (delta > maximumForwardGap) {
      // A forward seek or missing interval invalidates this continuous pass.
      // The reviewer must return to the beginning and play through again.
      _discontinuities += 1;
      _startedFromBeginning = false;
      _lastObserved = null;
      _contiguousCoveredUntil = Duration.zero;
      if (isPlaying && normalized <= startTolerance) {
        _startedFromBeginning = true;
        _lastObserved = normalized;
        _contiguousCoveredUntil = normalized;
      }
      return;
    }

    _lastObserved = normalized;
    if (normalized > _contiguousCoveredUntil) {
      _contiguousCoveredUntil = normalized;
    }

    final remaining = duration - _contiguousCoveredUntil;
    final reachedEnd = remaining <= endTolerance;
    if ((isPlaying && reachedEnd) ||
        (completed && reachedEnd && normalized >= duration - endTolerance)) {
      _contiguousCoveredUntil = duration;
      _complete = true;
    }
  }

  Duration _clampPosition(Duration value) {
    if (value < Duration.zero) return Duration.zero;
    if (value > duration) return duration;
    return value;
  }

  Map<String, Object> evidence() {
    if (!_complete) {
      throw StateError('full_clip_review_not_complete');
    }
    return {
      'full_clip_playback_verified': true,
      'full_clip_duration_ms': duration.inMilliseconds,
      'full_clip_coverage_ratio': 1.0,
      'full_clip_forward_discontinuities': _discontinuities,
      'full_clip_review_policy':
          'CONTIGUOUS_FROM_START_ACTIVE_PLAYBACK_EXPLICIT_COMPLETION_V3',
    };
  }
}
