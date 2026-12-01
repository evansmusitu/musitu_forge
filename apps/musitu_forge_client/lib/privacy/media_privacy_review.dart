import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:image/image.dart' as image;
import 'package:media_kit/media_kit.dart' as media_kit;
import 'package:media_kit_video/media_kit_video.dart' as media_video;

import '../domain/field_custody_contract.dart';
import 'full_clip_review_tracker.dart';
import 'image_redaction.dart';

class ReviewedMedia {
  const ReviewedMedia({required this.bytes, required this.privacyManifest});

  final Uint8List bytes;
  final Map<String, Object?> privacyManifest;
}

Future<ReviewedMedia?> reviewMediaPrivacy({
  required BuildContext context,
  required Uint8List bytes,
  required String mediaKind,
}) {
  if (mediaKind == 'image') {
    return showDialog<ReviewedMedia>(
      context: context,
      barrierDismissible: false,
      builder: (_) => ImagePrivacyReviewDialog(sourceBytes: bytes),
    );
  }
  if (mediaKind == 'video') {
    return showDialog<ReviewedMedia>(
      context: context,
      barrierDismissible: false,
      builder: (_) => VideoPrivacyReviewDialog(sourceBytes: bytes),
    );
  }
  throw const FormatException('privacy_media_kind_unsupported');
}

class ImagePrivacyReviewDialog extends StatefulWidget {
  const ImagePrivacyReviewDialog({super.key, required this.sourceBytes});

  final Uint8List sourceBytes;

  @override
  State<ImagePrivacyReviewDialog> createState() => _ImagePrivacyReviewDialogState();
}

class _ImagePrivacyReviewDialogState extends State<ImagePrivacyReviewDialog> {
  final List<NormalizedRedactionRect> rectangles = [];
  Offset? dragStart;
  Offset? dragCurrent;
  bool reviewed = false;
  late final double aspectRatio;
  String? decodeError;

  @override
  void initState() {
    super.initState();
    try {
      final decoded = image.decodeImage(widget.sourceBytes);
      if (decoded == null || decoded.width <= 0 || decoded.height <= 0) {
        throw const FormatException('privacy_image_decode_failed');
      }
      aspectRatio = decoded.width / decoded.height;
    } catch (error) {
      aspectRatio = 1;
      decodeError = error.toString();
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Privacy review'),
      content: SizedBox(
        width: 720,
        child: SingleChildScrollView(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text(
                'Drag over any unrelated face, name, address, plate, credential, confidential screen or other private content. The redaction is burned into fresh pixels before encryption.',
              ),
              const SizedBox(height: 12),
              if (decodeError != null)
                Text(decodeError!, style: TextStyle(color: Theme.of(context).colorScheme.error))
              else
                AspectRatio(
                  aspectRatio: aspectRatio,
                  child: LayoutBuilder(
                    builder: (context, constraints) {
                      return GestureDetector(
                        behavior: HitTestBehavior.opaque,
                        onPanStart: (details) => setState(() {
                          dragStart = details.localPosition;
                          dragCurrent = details.localPosition;
                        }),
                        onPanUpdate: (details) => setState(() => dragCurrent = details.localPosition),
                        onPanEnd: (_) => _finishRect(constraints.biggest),
                        child: Stack(
                          fit: StackFit.expand,
                          children: [
                            Image.memory(widget.sourceBytes, fit: BoxFit.fill, gaplessPlayback: true),
                            CustomPaint(
                              painter: _RedactionPainter(
                                rectangles: rectangles,
                                draftStart: dragStart,
                                draftEnd: dragCurrent,
                              ),
                            ),
                          ],
                        ),
                      );
                    },
                  ),
                ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  OutlinedButton.icon(
                    onPressed: rectangles.isEmpty
                        ? null
                        : () => setState(() => rectangles.removeLast()),
                    icon: const Icon(Icons.undo),
                    label: const Text('Undo redaction'),
                  ),
                  OutlinedButton.icon(
                    onPressed: rectangles.isEmpty
                        ? null
                        : () => setState(rectangles.clear),
                    icon: const Icon(Icons.clear_all),
                    label: const Text('Clear redactions'),
                  ),
                ],
              ),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                value: reviewed,
                onChanged: decodeError == null
                    ? (value) => setState(() => reviewed = value ?? false)
                    : null,
                title: const Text(
                  'I reviewed the full image and all remaining content is permitted and relevant to this field-evidence assignment.',
                ),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Cancel')),
        FilledButton(
          onPressed: reviewed && decodeError == null ? _approve : null,
          child: const Text('Sanitize & approve'),
        ),
      ],
    );
  }

  void _finishRect(Size size) {
    final start = dragStart;
    final end = dragCurrent;
    dragStart = null;
    dragCurrent = null;
    if (start == null || end == null || size.width <= 0 || size.height <= 0) {
      setState(() {});
      return;
    }
    final left = (start.dx < end.dx ? start.dx : end.dx).clamp(0.0, size.width) / size.width;
    final right = (start.dx > end.dx ? start.dx : end.dx).clamp(0.0, size.width) / size.width;
    final top = (start.dy < end.dy ? start.dy : end.dy).clamp(0.0, size.height) / size.height;
    final bottom = (start.dy > end.dy ? start.dy : end.dy).clamp(0.0, size.height) / size.height;
    if (right - left < 0.01 || bottom - top < 0.01) {
      setState(() {});
      return;
    }
    setState(() {
      rectangles.add(
        NormalizedRedactionRect(left: left, top: top, right: right, bottom: bottom),
      );
    });
  }

  void _approve() {
    final result = const ImagePrivacyRedactor().sanitize(
      sourceBytes: widget.sourceBytes,
      rectangles: rectangles,
    );
    final manifest = <String, Object?>{
      ...result.privacyManifest(reviewedAt: DateTime.now().toUtc().toIso8601String()),
      'status': 'APPROVED',
      'review_method': 'HUMAN_IMAGE_REVIEW_WITH_MANUAL_REDACTION',
    };
    Navigator.of(context).pop(
      ReviewedMedia(bytes: result.bytes, privacyManifest: manifest),
    );
  }
}

class VideoPrivacyReviewDialog extends StatefulWidget {
  const VideoPrivacyReviewDialog({super.key, required this.sourceBytes});

  final Uint8List sourceBytes;

  @override
  State<VideoPrivacyReviewDialog> createState() => _VideoPrivacyReviewDialogState();
}

class _VideoPrivacyReviewDialogState extends State<VideoPrivacyReviewDialog> {
  late final media_kit.Player player;
  late final media_video.VideoController videoController;
  final List<StreamSubscription<Object?>> subscriptions = [];

  FullClipReviewTracker? tracker;
  Duration position = Duration.zero;
  Duration duration = Duration.zero;
  bool playing = false;
  bool playbackReady = false;
  bool noSensitiveContent = false;
  String? playbackError;
  late final String sourceMimeType;

  @override
  void initState() {
    super.initState();
    media_kit.MediaKit.ensureInitialized();
    player = media_kit.Player();
    videoController = media_video.VideoController(player);
    sourceMimeType = _videoMimeType(widget.sourceBytes);
    _bindPlayerStreams();
    unawaited(_initializePlayback());
  }

  void _bindPlayerStreams() {
    subscriptions.add(
      player.stream.position.listen((value) {
        position = value;
        _observePlayback();
      }),
    );
    subscriptions.add(
      player.stream.duration.listen((value) {
        if (value <= Duration.zero) return;
        final changed = duration != value;
        duration = value;
        if (tracker == null || changed) {
          tracker = FullClipReviewTracker(duration: value);
          noSensitiveContent = false;
        }
        if (mounted) setState(() {});
      }),
    );
    subscriptions.add(
      player.stream.playing.listen((value) {
        playing = value;
        _observePlayback();
      }),
    );
    subscriptions.add(
      player.stream.completed.listen((value) {
        if (!value) return;
        final active = tracker;
        if (active != null) {
          active.observe(
            position: duration > Duration.zero ? duration : position,
            isPlaying: false,
            completed: true,
          );
        }
        if (mounted) setState(() {});
      }),
    );
  }

  Future<void> _initializePlayback() async {
    try {
      if (widget.sourceBytes.isEmpty) {
        throw const FormatException('privacy_video_empty');
      }
      final media = await media_kit.Media.memory(
        widget.sourceBytes,
        type: sourceMimeType,
      );
      await player.open(media, play: false);
      if (!mounted) return;
      setState(() => playbackReady = true);
    } catch (error) {
      if (!mounted) return;
      setState(() => playbackError = error.toString());
    }
  }

  void _observePlayback() {
    final active = tracker;
    if (active == null) {
      if (mounted) setState(() {});
      return;
    }
    final before = active.discontinuities;
    active.observe(position: position, isPlaying: playing);
    if (active.discontinuities != before) {
      noSensitiveContent = false;
    }
    if (mounted) setState(() {});
  }

  Future<void> _togglePlayback() async {
    if (!playbackReady || playbackError != null) return;
    if (playing) {
      await player.pause();
    } else {
      await player.play();
    }
  }

  Future<void> _restartReview() async {
    await player.pause();
    await player.seek(Duration.zero);
    tracker?.reset();
    position = Duration.zero;
    noSensitiveContent = false;
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    for (final subscription in subscriptions) {
      unawaited(subscription.cancel());
    }
    unawaited(player.dispose());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final active = tracker;
    final reviewComplete = active?.complete ?? false;
    final progress = active?.coverageRatio ?? 0.0;
    return AlertDialog(
      title: const Text('Full-video privacy review'),
      content: SizedBox(
        width: 760,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Text(
                'The clip must be played continuously from the beginning through completion. Seeking forward, skipping playback, or leaving an unreviewed interval invalidates the pass. The source bytes stay in memory; this review does not create another plaintext file.',
              ),
              const SizedBox(height: 12),
              AspectRatio(
                aspectRatio: 16 / 9,
                child: DecoratedBox(
                  decoration: BoxDecoration(color: Colors.black, borderRadius: BorderRadius.circular(8)),
                  child: playbackError != null
                      ? Center(
                          child: Padding(
                            padding: const EdgeInsets.all(16),
                            child: Text(
                              'Playback unavailable. Approval remains locked.\n$playbackError',
                              textAlign: TextAlign.center,
                            ),
                          ),
                        )
                      : media_video.Video(
                          controller: videoController,
                          controls: media_video.NoVideoControls,
                        ),
                ),
              ),
              const SizedBox(height: 10),
              LinearProgressIndicator(value: progress),
              const SizedBox(height: 6),
              Text(
                reviewComplete
                    ? 'Full clip playback verified.'
                    : 'Reviewed ${(progress * 100).clamp(0, 100).toStringAsFixed(0)}% · ${_formatDuration(position)} / ${duration > Duration.zero ? _formatDuration(duration) : 'duration pending'}',
              ),
              if ((active?.discontinuities ?? 0) > 0)
                Padding(
                  padding: const EdgeInsets.only(top: 6),
                  child: Text(
                    'A forward playback discontinuity was detected. Restart from the beginning to earn a new complete pass.',
                    style: TextStyle(color: Theme.of(context).colorScheme.error),
                  ),
                ),
              const SizedBox(height: 10),
              Wrap(
                spacing: 10,
                runSpacing: 10,
                children: [
                  FilledButton.icon(
                    onPressed: playbackReady && playbackError == null ? _togglePlayback : null,
                    icon: Icon(playing ? Icons.pause : Icons.play_arrow),
                    label: Text(playing ? 'Pause' : 'Play'),
                  ),
                  OutlinedButton.icon(
                    onPressed: playbackReady ? _restartReview : null,
                    icon: const Icon(Icons.restart_alt),
                    label: const Text('Restart review'),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              const Text(
                'This client does not claim automatic video redaction. If unrelated faces, names, addresses, plates, credentials, confidential screens, or other private content appear, cancel and recapture or sanitize the source in an approved workflow.',
              ),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                value: noSensitiveContent,
                onChanged: reviewComplete
                    ? (value) => setState(() => noSensitiveContent = value ?? false)
                    : null,
                title: const Text(
                  'After completing the full playback review, I confirm that no unrelated sensitive/private content remains in this clip.',
                ),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Cancel')),
        FilledButton(
          onPressed: reviewComplete && noSensitiveContent ? _approve : null,
          child: const Text('Approve clip'),
        ),
      ],
    );
  }

  void _approve() {
    final active = tracker;
    if (active == null || !active.complete || !noSensitiveContent) {
      throw StateError('full_clip_privacy_review_incomplete');
    }
    Navigator.of(context).pop(
      ReviewedMedia(
        bytes: widget.sourceBytes,
        privacyManifest: <String, Object?>{
          'schema': 'musitu.forge.client_privacy_review.v1',
          'status': 'APPROVED',
          'reviewed_at': DateTime.now().toUtc().toIso8601String(),
          'human_review_confirmed': true,
          'review_method': ForgeFieldProtocol.fullClipVideoReviewMethod,
          'reviewer_asserted_no_sensitive_content': true,
          'automated_video_redaction_claimed': false,
          'metadata_reencoded': false,
          'pixel_redaction_applied': false,
          'source_mime_type': sourceMimeType,
          ...active.evidence(),
        },
      ),
    );
  }

  static String _formatDuration(Duration value) {
    final totalSeconds = value.inSeconds < 0 ? 0 : value.inSeconds;
    final minutes = totalSeconds ~/ 60;
    final seconds = totalSeconds % 60;
    return '$minutes:${seconds.toString().padLeft(2, '0')}';
  }
}

String _videoMimeType(Uint8List bytes) {
  if (bytes.length >= 4 &&
      bytes[0] == 0x1A &&
      bytes[1] == 0x45 &&
      bytes[2] == 0xDF &&
      bytes[3] == 0xA3) {
    return 'video/webm';
  }
  if (bytes.length >= 12 &&
      bytes[4] == 0x66 &&
      bytes[5] == 0x74 &&
      bytes[6] == 0x79 &&
      bytes[7] == 0x70) {
    final brand = String.fromCharCodes(bytes.sublist(8, 12));
    if (brand == 'qt  ') return 'video/quicktime';
  }
  return 'video/mp4';
}

class _RedactionPainter extends CustomPainter {
  const _RedactionPainter({
    required this.rectangles,
    required this.draftStart,
    required this.draftEnd,
  });

  final List<NormalizedRedactionRect> rectangles;
  final Offset? draftStart;
  final Offset? draftEnd;

  @override
  void paint(Canvas canvas, Size size) {
    final fill = Paint()..color = Colors.black.withValues(alpha: 0.82);
    final border = Paint()
      ..color = Colors.redAccent
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2;
    for (final rect in rectangles) {
      final resolved = Rect.fromLTRB(
        rect.left * size.width,
        rect.top * size.height,
        rect.right * size.width,
        rect.bottom * size.height,
      );
      canvas.drawRect(resolved, fill);
      canvas.drawRect(resolved, border);
    }
    if (draftStart != null && draftEnd != null) {
      canvas.drawRect(Rect.fromPoints(draftStart!, draftEnd!), border);
    }
  }

  @override
  bool shouldRepaint(covariant _RedactionPainter oldDelegate) => true;
}
