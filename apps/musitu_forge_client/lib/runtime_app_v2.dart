import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:file_selector/file_selector.dart' as fs;
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'app.dart'
    show CameraCapturePage, CaptureMode, CapturedMedia, SafetyPage, StatusPill;
import 'domain/extended_evidence_candidate.dart';
import 'domain/field_custody_contract.dart';
import 'domain/video_sequence_plan.dart';
import 'privacy/media_privacy_review.dart';
import 'runtime_app.dart'
    show
        AuthorityPage,
        ForgeFailClosedStartup,
        ForgeRuntimeController,
        RuntimeBanner,
        RuntimeEvidencePage;
import 'storage/encrypted_evidence_store.dart';

Future<void> runUniversalForgeRuntimeV2() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    final controller = await ForgeRuntimeController.create();
    runApp(UniversalForgeRuntimeV2(controller: controller));
  } catch (error) {
    runApp(ForgeFailClosedStartup(error: error));
  }
}

class UniversalForgeRuntimeV2 extends StatefulWidget {
  const UniversalForgeRuntimeV2({super.key, required this.controller});

  final ForgeRuntimeController controller;

  @override
  State<UniversalForgeRuntimeV2> createState() => _UniversalForgeRuntimeV2State();
}

class _UniversalForgeRuntimeV2State extends State<UniversalForgeRuntimeV2> {
  @override
  void dispose() {
    widget.controller.shutdown();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'MUSITU FORGE',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        brightness: Brightness.dark,
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF00C2A8),
          brightness: Brightness.dark,
        ),
        scaffoldBackgroundColor: const Color(0xFF07110F),
        cardTheme: const CardThemeData(margin: EdgeInsets.zero, clipBehavior: Clip.antiAlias),
      ),
      home: SecureRuntimeShell(controller: controller),
    );
  }
}

class SecureRuntimeShell extends StatefulWidget {
  const SecureRuntimeShell({super.key, required this.controller});

  final ForgeRuntimeController controller;

  @override
  State<SecureRuntimeShell> createState() => _SecureRuntimeShellState();
}

class _SecureRuntimeShellState extends State<SecureRuntimeShell> {
  int index = 0;

  static const destinations = <NavigationDestination>[
    NavigationDestination(
      icon: Icon(Icons.verified_user_outlined),
      selectedIcon: Icon(Icons.verified_user),
      label: 'Authority',
    ),
    NavigationDestination(
      icon: Icon(Icons.add_a_photo_outlined),
      selectedIcon: Icon(Icons.add_a_photo),
      label: 'Capture',
    ),
    NavigationDestination(
      icon: Icon(Icons.inventory_2_outlined),
      selectedIcon: Icon(Icons.inventory_2),
      label: 'Evidence',
    ),
    NavigationDestination(
      icon: Icon(Icons.health_and_safety_outlined),
      selectedIcon: Icon(Icons.health_and_safety),
      label: 'Safety',
    ),
  ];

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: widget.controller,
      builder: (context, _) {
        final pages = <Widget>[
          AuthorityPage(controller: widget.controller, onReady: () => _go(1)),
          PrivacyCapturePage(controller: widget.controller, onQueued: () => _go(2)),
          RuntimeEvidencePage(controller: widget.controller),
          const SafetyPage(),
        ];
        return LayoutBuilder(
          builder: (context, constraints) {
            final wide = constraints.maxWidth >= 900;
            final content = SafeArea(
              child: Column(
                children: [
                  RuntimeBanner(controller: widget.controller),
                  Expanded(child: pages[index]),
                ],
              ),
            );
            if (!wide) {
              return Scaffold(
                body: content,
                bottomNavigationBar: NavigationBar(
                  selectedIndex: index,
                  onDestinationSelected: _go,
                  destinations: destinations,
                ),
              );
            }
            return Scaffold(
              body: Row(
                children: [
                  NavigationRail(
                    selectedIndex: index,
                    onDestinationSelected: _go,
                    extended: constraints.maxWidth >= 1180,
                    labelType: constraints.maxWidth >= 1180
                        ? NavigationRailLabelType.none
                        : NavigationRailLabelType.all,
                    destinations: destinations
                        .map(
                          (item) => NavigationRailDestination(
                            icon: item.icon,
                            selectedIcon: item.selectedIcon,
                            label: Text(item.label),
                          ),
                        )
                        .toList(),
                  ),
                  const VerticalDivider(width: 1),
                  Expanded(child: content),
                ],
              ),
            );
          },
        );
      },
    );
  }

  void _go(int value) => setState(() => index = value);
}

class PrivacyCapturePage extends StatefulWidget {
  const PrivacyCapturePage({super.key, required this.controller, required this.onQueued});

  final ForgeRuntimeController controller;
  final VoidCallback onQueued;

  @override
  State<PrivacyCapturePage> createState() => _PrivacyCapturePageState();
}

class _PrivacyCapturePageState extends State<PrivacyCapturePage> {
  CaptureRequirement requirement = ForgeFieldProtocol.requirements.first;
  bool permissionConfirmed = false;
  bool safetyConfirmed = false;
  bool qualifiedTechnicianConfirmed = false;
  bool deenergizedConfirmed = false;
  bool busy = false;

  bool get cameraSupported => kIsWeb ||
      defaultTargetPlatform == TargetPlatform.android ||
      defaultTargetPlatform == TargetPlatform.iOS;

  @override
  Widget build(BuildContext context) {
    final assignment = widget.controller.assignment;
    if (assignment == null) {
      return const Center(
        child: Padding(
          padding: EdgeInsets.all(24),
          child: Text(
            'Capture locked. Activate this device and select a verified V9 assignment first.',
            textAlign: TextAlign.center,
          ),
        ),
      );
    }

    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text(
          'Guided capture + privacy review',
          style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800),
        ),
        const SizedBox(height: 8),
        Text('${assignment.manufacturer} ${assignment.model} · ${assignment.siteId}'),
        const SizedBox(height: 10),
        Card(
          child: ListTile(
            leading: Icon(
              widget.controller.hasCurrentOnlineAuthority
                  ? Icons.cloud_done_outlined
                  : Icons.cloud_off_outlined,
            ),
            title: Text(widget.controller.authorityStatusLabel),
            subtitle: Text(
              widget.controller.hasCurrentOnlineAuthority
                  ? 'The selected assignment has a fresh signed online authority status.'
                  : 'Local capture may continue only as encrypted LOCAL_UNSEALED evidence under the signed assignment and existing safety/privacy gates. This is not current online authorization.',
            ),
          ),
        ),
        const SizedBox(height: 16),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                DropdownButtonFormField<CaptureRequirement>(
                  initialValue: requirement,
                  decoration: const InputDecoration(
                    labelText: 'V9 capture step',
                    border: OutlineInputBorder(),
                  ),
                  items: ForgeFieldProtocol.requirements
                      .map(
                        (item) => DropdownMenuItem(
                          value: item,
                          child: Text(
                            '${item.phase} · ${item.view}${item.mandatory ? '' : ' · optional'}',
                          ),
                        ),
                      )
                      .toList(),
                  onChanged: (value) => setState(() {
                    requirement = value ?? requirement;
                    qualifiedTechnicianConfirmed = false;
                    deenergizedConfirmed = false;
                  }),
                ),
                const SizedBox(height: 10),
                Text(requirement.description),
                if (requirement.minimumSeconds > 0)
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Text(
                      'Minimum source-video duration: ${requirement.minimumSeconds.toStringAsFixed(0)} seconds. Raw video is a source only; the signed custody receipt must confirm server frame derivation.',
                    ),
                  ),
                const Divider(height: 28),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  value: permissionConfirmed,
                  onChanged: (value) => setState(() => permissionConfirmed = value ?? false),
                  title: const Text('Site/customer capture permission is confirmed'),
                ),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  value: safetyConfirmed,
                  onChanged: (value) => setState(() => safetyConfirmed = value ?? false),
                  title: const Text('Normal safe-work procedure is confirmed'),
                ),
                if (requirement.requiresQualifiedTechnician)
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    value: qualifiedTechnicianConfirmed,
                    onChanged: (value) =>
                        setState(() => qualifiedTechnicianConfirmed = value ?? false),
                    title: const Text('Qualified technician requirement is confirmed'),
                  ),
                if (requirement.requiresDeenergizedConfirmation)
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    value: deenergizedConfirmed,
                    onChanged: (value) => setState(() => deenergizedConfirmed = value ?? false),
                    title: const Text('Required de-energization is confirmed'),
                  ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    if (cameraSupported && requirement.mediaKind == 'image')
                      FilledButton.icon(
                        onPressed: busy ? null : _capturePhoto,
                        icon: const Icon(Icons.camera_alt),
                        label: const Text('Take photo'),
                      ),
                    if (cameraSupported && requirement.mediaKind == 'video_frame')
                      FilledButton.icon(
                        onPressed: busy ? null : _captureVideo,
                        icon: const Icon(Icons.videocam),
                        label: const Text('Record source video'),
                      ),
                    OutlinedButton.icon(
                      onPressed: busy ? null : _importMedia,
                      icon: const Icon(Icons.upload_file),
                      label: const Text('Import permitted media'),
                    ),
                  ],
                ),
                if (busy) ...[
                  const SizedBox(height: 12),
                  const LinearProgressIndicator(),
                ],
                const SizedBox(height: 10),
                const Text(
                  'Nothing is queued until the privacy-review screen is explicitly approved.',
                  style: TextStyle(fontWeight: FontWeight.w600),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  bool _gatesPass() {
    if (!permissionConfirmed || !safetyConfirmed) {
      _message('Permission and safe-work confirmations are required.');
      return false;
    }
    if (requirement.requiresQualifiedTechnician && !qualifiedTechnicianConfirmed) {
      _message('This step requires explicit technician qualification confirmation.');
      return false;
    }
    if (requirement.requiresDeenergizedConfirmation && !deenergizedConfirmed) {
      _message('Terminal/wiring capture is blocked until de-energization is confirmed.');
      return false;
    }
    return true;
  }

  Future<bool> _authorityGate() async {
    final allowed = await widget.controller.prepareLocalCapture();
    if (!mounted) return false;
    if (!allowed) {
      _message('Capture locked by cryptographically verified authority revocation.');
      return false;
    }
    if (!widget.controller.hasCurrentOnlineAuthority) {
      _message(
        'Online authority is unavailable or stale. This capture will remain encrypted LOCAL_UNSEALED until the server independently revalidates authority.',
      );
    }
    return true;
  }

  Future<void> _importMedia() async {
    if (!_gatesPass()) return;
    if (!await _authorityGate()) return;
    final extensions = requirement.mediaKind == 'image'
        ? const ['jpg', 'jpeg', 'png', 'heic', 'webp']
        : const ['mp4', 'mov', 'webm'];
    final file = await fs.openFile(
      acceptedTypeGroups: [
        fs.XTypeGroup(label: 'field evidence', extensions: extensions),
      ],
    );
    if (file == null) return;
    await _reviewThenQueue(
      await file.readAsBytes(),
      file.name,
      requirement.mediaKind == 'image' ? 'image' : 'video',
    );
  }

  Future<void> _capturePhoto() async {
    if (!_gatesPass()) return;
    if (!await _authorityGate()) return;
    final captured = await Navigator.of(context).push<CapturedMedia>(
      MaterialPageRoute(builder: (_) => const CameraCapturePage(mode: CaptureMode.photo)),
    );
    if (captured != null) {
      await _reviewThenQueue(captured.bytes, captured.name, 'image');
    }
  }

  Future<void> _captureVideo() async {
    if (!_gatesPass()) return;
    if (!await _authorityGate()) return;
    final captured = await Navigator.of(context).push<CapturedMedia>(
      MaterialPageRoute(
        builder: (_) => CameraCapturePage(
          mode: CaptureMode.video,
          minimumSeconds: requirement.minimumSeconds,
        ),
      ),
    );
    if (captured != null) {
      await _reviewThenQueue(captured.bytes, captured.name, 'video');
    }
  }

  Future<void> _reviewThenQueue(
    Uint8List sourceBytes,
    String originalName,
    String mediaKind,
  ) async {
    setState(() => busy = true);
    try {
      final reviewed = await reviewMediaPrivacy(
        context: context,
        bytes: sourceBytes,
        mediaKind: mediaKind,
      );
      if (reviewed == null) return;
      final plan = mediaKind == 'video'
          ? VideoSequencePlan.forRequirement(requirement).payload
          : null;
      final queued = await widget.controller.queueReviewedEvidence(
        bytes: reviewed.bytes,
        originalName: originalName,
        mediaKind: mediaKind,
        requirement: requirement,
        permissionConfirmed: permissionConfirmed,
        safetyConfirmed: safetyConfirmed,
        qualifiedTechnicianConfirmed: qualifiedTechnicianConfirmed,
        deenergizedConfirmed: deenergizedConfirmed,
        privacyReview: reviewed.privacyManifest,
        sequencePlan: plan,
      );
      if (!mounted) return;
      _message('Privacy-reviewed and encrypted: ${queued.assetSha256.substring(0, 16)}…');
      widget.onQueued();
    } catch (error) {
      if (mounted) _message('Evidence rejected: $error');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  void _message(String value) =>
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(value)));
}

extension PrivacyReviewedEvidenceQueue on ForgeRuntimeController {
  Future<EvidenceQueueSnapshot> queueReviewedEvidence({
    required Uint8List bytes,
    required String originalName,
    required String mediaKind,
    required CaptureRequirement requirement,
    required bool permissionConfirmed,
    required bool safetyConfirmed,
    required bool qualifiedTechnicianConfirmed,
    required bool deenergizedConfirmed,
    required Map<String, Object?> privacyReview,
    Map<String, Object?>? sequencePlan,
  }) async {
    final beforeRefresh = assignment;
    if (beforeRefresh == null) {
      throw StateError('signed_capture_assignment_required');
    }
    await refreshAuthorityStatus(background: true);
    final active = assignment;
    if (active == null || active.assignmentId != beforeRefresh.assignmentId) {
      throw StateError('verified_authority_revoked_or_assignment_changed');
    }
    if (bytes.isEmpty) throw StateError('asset_empty');
    final assetSha = sha256.convert(bytes).toString();
    final created = DateTime.now().toUtc();
    final evidenceId = '${created.microsecondsSinceEpoch}-${assetSha.substring(0, 16)}';
    final candidate = ExtendedEvidenceCandidate(
      evidenceId: evidenceId,
      assignment: active,
      assetSha256: assetSha,
      byteLength: bytes.length,
      originalName: originalName,
      mediaKind: mediaKind,
      phase: requirement.phase,
      view: requirement.view,
      capturedAt: created.toIso8601String(),
      permissionConfirmed: permissionConfirmed,
      safetyConfirmed: safetyConfirmed,
      qualifiedTechnicianConfirmed: qualifiedTechnicianConfirmed,
      deenergizedConfirmed: deenergizedConfirmed,
      privacyReview: privacyReview,
      sequencePlan: sequencePlan,
    );
    candidate.validate();
    final result = await store.put(candidate: candidate, mediaBytes: bytes);
    await refreshQueue();
    return result;
  }
}
