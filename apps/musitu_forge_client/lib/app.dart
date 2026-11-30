import 'dart:convert';
import 'dart:typed_data';

import 'package:camera/camera.dart' as cam;
import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:crypto/crypto.dart';
import 'package:file_selector/file_selector.dart' as fs;
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'domain/field_custody_contract.dart';

void runMusituForgeApp() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const MusituForgeApp());
}

class MusituForgeApp extends StatefulWidget {
  const MusituForgeApp({super.key});

  @override
  State<MusituForgeApp> createState() => _MusituForgeAppState();
}

class _MusituForgeAppState extends State<MusituForgeApp> {
  final ForgeSessionController session = ForgeSessionController();

  @override
  void dispose() {
    session.dispose();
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
      home: ForgeShell(session: session),
    );
  }
}

class ForgeShell extends StatefulWidget {
  const ForgeShell({super.key, required this.session});
  final ForgeSessionController session;

  @override
  State<ForgeShell> createState() => _ForgeShellState();
}

class _ForgeShellState extends State<ForgeShell> {
  int index = 0;

  static const destinations = <NavigationDestination>[
    NavigationDestination(icon: Icon(Icons.dashboard_outlined), selectedIcon: Icon(Icons.dashboard), label: 'Home'),
    NavigationDestination(icon: Icon(Icons.assignment_outlined), selectedIcon: Icon(Icons.assignment), label: 'Assignment'),
    NavigationDestination(icon: Icon(Icons.add_a_photo_outlined), selectedIcon: Icon(Icons.add_a_photo), label: 'Capture'),
    NavigationDestination(icon: Icon(Icons.inventory_2_outlined), selectedIcon: Icon(Icons.inventory_2), label: 'Evidence'),
    NavigationDestination(icon: Icon(Icons.health_and_safety_outlined), selectedIcon: Icon(Icons.health_and_safety), label: 'Safety'),
  ];

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: widget.session,
      builder: (context, _) {
        final pages = <Widget>[
          HomePage(session: widget.session, navigate: _navigate),
          AssignmentPage(session: widget.session, onLoaded: () => _navigate(2)),
          CapturePage(session: widget.session, onQueued: () => _navigate(3)),
          EvidenceQueuePage(session: widget.session),
          const SafetyPage(),
        ];
        return LayoutBuilder(
          builder: (context, constraints) {
            final wide = constraints.maxWidth >= 900;
            final content = SafeArea(
              child: Column(
                children: [
                  const ProductBanner(),
                  Expanded(child: pages[index]),
                ],
              ),
            );
            if (!wide) {
              return Scaffold(
                body: content,
                bottomNavigationBar: NavigationBar(
                  selectedIndex: index,
                  onDestinationSelected: _navigate,
                  destinations: destinations,
                ),
              );
            }
            return Scaffold(
              body: Row(
                children: [
                  NavigationRail(
                    selectedIndex: index,
                    onDestinationSelected: _navigate,
                    extended: constraints.maxWidth >= 1180,
                    labelType: constraints.maxWidth >= 1180 ? NavigationRailLabelType.none : NavigationRailLabelType.all,
                    destinations: destinations
                        .map((item) => NavigationRailDestination(icon: item.icon, selectedIcon: item.selectedIcon, label: Text(item.label)))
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

  void _navigate(int next) => setState(() => index = next);
}

class ProductBanner extends StatelessWidget {
  const ProductBanner({super.key});

  @override
  Widget build(BuildContext context) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 10),
      color: Theme.of(context).colorScheme.surfaceContainerHigh,
      child: Wrap(
        spacing: 12,
        runSpacing: 6,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Text('MUSITU FORGE', style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800)),
          const StatusPill(label: 'UNIVERSAL CLIENT ALPHA', icon: Icons.devices_other),
          const StatusPill(label: 'NOT PRODUCTION AUTHORIZED', icon: Icons.lock_outline),
        ],
      ),
    );
  }
}

class HomePage extends StatelessWidget {
  const HomePage({super.key, required this.session, required this.navigate});
  final ForgeSessionController session;
  final ValueChanged<int> navigate;

  @override
  Widget build(BuildContext context) {
    final assignment = session.assignment;
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text('Verified field work, one evidence chain.', style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800)),
        const SizedBox(height: 8),
        Text(
          'Android · iOS/iPadOS · Web/PWA · Windows · macOS · Linux',
          style: Theme.of(context).textTheme.titleMedium,
        ),
        const SizedBox(height: 20),
        LayoutBuilder(
          builder: (context, constraints) {
            final columns = constraints.maxWidth >= 1000 ? 4 : constraints.maxWidth >= 620 ? 2 : 1;
            final width = (constraints.maxWidth - ((columns - 1) * 12)) / columns;
            final cards = <Widget>[
              ActionCard(
                title: assignment == null ? 'Load assignment' : 'Assignment verified',
                subtitle: assignment == null ? 'Capture stays locked until a V9 assignment is loaded.' : assignment.assignmentId,
                icon: assignment == null ? Icons.assignment_late_outlined : Icons.assignment_turned_in_outlined,
                action: () => navigate(1),
              ),
              ActionCard(
                title: 'Guided capture',
                subtitle: assignment == null ? 'Locked' : 'Protocol ${ForgeFieldProtocol.id} v${ForgeFieldProtocol.version}',
                icon: Icons.add_a_photo,
                action: assignment == null ? null : () => navigate(2),
              ),
              ActionCard(
                title: 'Evidence queue',
                subtitle: '${session.items.length} local unsealed candidate${session.items.length == 1 ? '' : 's'}',
                icon: Icons.inventory_2,
                action: () => navigate(3),
              ),
              ActionCard(
                title: 'Safety gate',
                subtitle: 'Rights, qualification and safe-work controls stay explicit.',
                icon: Icons.health_and_safety,
                action: () => navigate(4),
              ),
            ];
            return Wrap(spacing: 12, runSpacing: 12, children: cards.map((card) => SizedBox(width: width, child: card)).toList());
          },
        ),
        const SizedBox(height: 20),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Trust boundary', style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w700)),
                const SizedBox(height: 10),
                const TrustRow(icon: Icons.key_outlined, title: 'Capture requires an assignment bound to the exact V9 protocol digest.'),
                const TrustRow(icon: Icons.fingerprint, title: 'Every selected media payload is SHA-256 bound locally.'),
                const TrustRow(icon: Icons.cloud_off_outlined, title: 'Local hashes are not authoritative custody receipts; upload remains disabled.'),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class AssignmentPage extends StatefulWidget {
  const AssignmentPage({super.key, required this.session, required this.onLoaded});
  final ForgeSessionController session;
  final VoidCallback onLoaded;

  @override
  State<AssignmentPage> createState() => _AssignmentPageState();
}

class _AssignmentPageState extends State<AssignmentPage> {
  final raw = TextEditingController();
  String? error;

  @override
  void dispose() {
    raw.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final assignment = widget.session.assignment;
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text('Capture assignment', style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800)),
        const SizedBox(height: 8),
        const Text('A public directory entry, email invitation, or local form is not enrollment. Load a custody-issued assignment object bound to the exact V9 protocol.'),
        const SizedBox(height: 18),
        if (assignment != null) AssignmentCard(assignment: assignment),
        if (assignment != null) const SizedBox(height: 14),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: raw,
                  minLines: 7,
                  maxLines: 14,
                  decoration: InputDecoration(
                    labelText: 'Assignment JSON',
                    hintText: '{"assignment_id":"…","protocol_digest":"${ForgeFieldProtocol.digest}"}',
                    border: const OutlineInputBorder(),
                    errorText: error,
                  ),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    FilledButton.icon(onPressed: _loadText, icon: const Icon(Icons.verified_outlined), label: const Text('Validate & load')),
                    OutlinedButton.icon(onPressed: _importJson, icon: const Icon(Icons.upload_file), label: const Text('Import assignment JSON')),
                    if (assignment != null)
                      TextButton.icon(onPressed: widget.session.clearAssignment, icon: const Icon(Icons.logout), label: const Text('Clear assignment')),
                  ],
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        SelectableText('Required V9 protocol SHA-256: ${ForgeFieldProtocol.digest}', style: Theme.of(context).textTheme.bodySmall),
      ],
    );
  }

  Future<void> _importJson() async {
    const type = fs.XTypeGroup(label: 'FORGE assignment', extensions: ['json']);
    final file = await fs.openFile(acceptedTypeGroups: [type]);
    if (file == null) return;
    raw.text = utf8.decode(await file.readAsBytes());
    _loadText();
  }

  void _loadText() {
    try {
      final decoded = jsonDecode(raw.text);
      if (decoded is! Map<String, dynamic>) throw const FormatException('assignment_json_object_required');
      widget.session.loadAssignment(CaptureAssignment.fromJson(decoded));
      setState(() => error = null);
      widget.onLoaded();
    } catch (value) {
      setState(() => error = value.toString());
    }
  }
}

class CapturePage extends StatefulWidget {
  const CapturePage({super.key, required this.session, required this.onQueued});
  final ForgeSessionController session;
  final VoidCallback onQueued;

  @override
  State<CapturePage> createState() => _CapturePageState();
}

class _CapturePageState extends State<CapturePage> {
  CaptureRequirement requirement = ForgeFieldProtocol.requirements.first;
  bool permissionConfirmed = false;
  bool safetyConfirmed = false;
  bool qualifiedTechnicianConfirmed = false;
  bool deenergizedConfirmed = false;
  bool busy = false;

  bool get cameraSupported => kIsWeb || defaultTargetPlatform == TargetPlatform.android || defaultTargetPlatform == TargetPlatform.iOS;

  @override
  Widget build(BuildContext context) {
    final assignment = widget.session.assignment;
    if (assignment == null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.lock_outline, size: 52),
              const SizedBox(height: 12),
              Text('Capture locked', style: Theme.of(context).textTheme.headlineSmall),
              const SizedBox(height: 8),
              const Text('Load a valid V9 capture assignment first.', textAlign: TextAlign.center),
            ],
          ),
        ),
      );
    }
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text('Guided capture', style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800)),
        const SizedBox(height: 8),
        Text('${assignment.manufacturer} ${assignment.model} · ${assignment.siteId} · ${assignment.technicianId}'),
        const SizedBox(height: 18),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                DropdownButtonFormField<CaptureRequirement>(
                  initialValue: requirement,
                  decoration: const InputDecoration(labelText: 'Required capture step', border: OutlineInputBorder()),
                  items: ForgeFieldProtocol.requirements
                      .map((item) => DropdownMenuItem(value: item, child: Text('${item.phase} · ${item.view}${item.mandatory ? '' : ' · optional'}')))
                      .toList(),
                  onChanged: (item) => setState(() {
                    requirement = item ?? requirement;
                    qualifiedTechnicianConfirmed = false;
                    deenergizedConfirmed = false;
                  }),
                ),
                const SizedBox(height: 10),
                Text(requirement.description),
                if (requirement.minimumSeconds > 0)
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Text('Minimum sequence duration: ${requirement.minimumSeconds.toStringAsFixed(0)} seconds'),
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
                    onChanged: (value) => setState(() => qualifiedTechnicianConfirmed = value ?? false),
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
                      FilledButton.icon(onPressed: busy ? null : _capturePhoto, icon: const Icon(Icons.camera_alt), label: const Text('Take photo')),
                    if (cameraSupported && requirement.mediaKind == 'video_frame')
                      FilledButton.icon(onPressed: busy ? null : _captureVideo, icon: const Icon(Icons.videocam), label: const Text('Record video')),
                    OutlinedButton.icon(onPressed: busy ? null : _importMedia, icon: const Icon(Icons.upload_file), label: const Text('Import media')),
                  ],
                ),
                if (busy) ...[const SizedBox(height: 14), const LinearProgressIndicator()],
              ],
            ),
          ),
        ),
        const SizedBox(height: 14),
        ProtocolChecklist(items: widget.session.items),
      ],
    );
  }

  bool _validateGates() {
    if (!permissionConfirmed || !safetyConfirmed) {
      _message('Permission and safety confirmations are required.');
      return false;
    }
    if (requirement.requiresQualifiedTechnician && !qualifiedTechnicianConfirmed) {
      _message('This step requires qualified-technician confirmation.');
      return false;
    }
    if (requirement.requiresDeenergizedConfirmation && !deenergizedConfirmed) {
      _message('This step requires confirmed de-energization.');
      return false;
    }
    return true;
  }

  Future<void> _importMedia() async {
    if (!_validateGates()) return;
    final extensions = requirement.mediaKind == 'image'
        ? const ['jpg', 'jpeg', 'png', 'heic', 'webp']
        : const ['mp4', 'mov', 'webm'];
    final media = fs.XTypeGroup(label: 'field evidence', extensions: extensions);
    final file = await fs.openFile(acceptedTypeGroups: [media]);
    if (file == null) return;
    await _queueBytes(await file.readAsBytes(), file.name, requirement.mediaKind == 'image' ? 'image' : 'video');
  }

  Future<void> _capturePhoto() async {
    if (!_validateGates()) return;
    final captured = await Navigator.of(context).push<CapturedMedia>(
      MaterialPageRoute(builder: (_) => const CameraCapturePage(mode: CaptureMode.photo)),
    );
    if (captured != null) await _queueBytes(captured.bytes, captured.name, 'image');
  }

  Future<void> _captureVideo() async {
    if (!_validateGates()) return;
    final captured = await Navigator.of(context).push<CapturedMedia>(
      MaterialPageRoute(builder: (_) => CameraCapturePage(mode: CaptureMode.video, minimumSeconds: requirement.minimumSeconds)),
    );
    if (captured != null) await _queueBytes(captured.bytes, captured.name, 'video');
  }

  Future<void> _queueBytes(Uint8List bytes, String name, String mediaKind) async {
    setState(() => busy = true);
    try {
      final item = widget.session.addCandidate(
        bytes: bytes,
        originalName: name,
        mediaKind: mediaKind,
        requirement: requirement,
        permissionConfirmed: permissionConfirmed,
        safetyConfirmed: safetyConfirmed,
        qualifiedTechnicianConfirmed: qualifiedTechnicianConfirmed,
        deenergizedConfirmed: deenergizedConfirmed,
      );
      if (!mounted) return;
      _message('Queued locally: ${item.assetSha256.substring(0, 16)}…');
      widget.onQueued();
    } catch (value) {
      if (mounted) _message('Candidate rejected: $value');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  void _message(String text) => ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
}

enum CaptureMode { photo, video }

class CameraCapturePage extends StatefulWidget {
  const CameraCapturePage({super.key, required this.mode, this.minimumSeconds = 0});
  final CaptureMode mode;
  final double minimumSeconds;

  @override
  State<CameraCapturePage> createState() => _CameraCapturePageState();
}

class _CameraCapturePageState extends State<CameraCapturePage> with WidgetsBindingObserver {
  cam.CameraController? camera;
  late Future<void> initialize;
  bool busy = false;
  DateTime? recordingStarted;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    initialize = _initializeCamera();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final active = camera;
    if (active == null || !active.value.isInitialized) return;
    if (state == AppLifecycleState.inactive) {
      active.dispose();
      camera = null;
    } else if (state == AppLifecycleState.resumed && mounted) {
      setState(() => initialize = _initializeCamera());
    }
  }

  Future<void> _initializeCamera() async {
    final devices = await cam.availableCameras();
    if (devices.isEmpty) throw StateError('No camera is available on this device.');
    final controller = cam.CameraController(devices.first, cam.ResolutionPreset.high, enableAudio: false);
    camera = controller;
    await controller.initialize();
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    camera?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: Text(widget.mode == CaptureMode.photo ? 'MUSITU photo capture' : 'MUSITU video capture')),
      body: FutureBuilder<void>(
        future: initialize,
        builder: (context, snapshot) {
          if (snapshot.connectionState != ConnectionState.done) return const Center(child: CircularProgressIndicator());
          if (snapshot.hasError) return Center(child: Padding(padding: const EdgeInsets.all(24), child: Text('Camera unavailable: ${snapshot.error}')));
          final controller = camera;
          if (controller == null || !controller.value.isInitialized) return const Center(child: Text('Camera unavailable.'));
          return Stack(
            fit: StackFit.expand,
            children: [
              Center(child: AspectRatio(aspectRatio: controller.value.aspectRatio, child: cam.CameraPreview(controller))),
              if (widget.mode == CaptureMode.video && widget.minimumSeconds > 0)
                Positioned(
                  top: 18,
                  left: 18,
                  right: 18,
                  child: Card(
                    child: Padding(
                      padding: const EdgeInsets.all(10),
                      child: Text('Required minimum duration: ${widget.minimumSeconds.toStringAsFixed(0)} seconds', textAlign: TextAlign.center),
                    ),
                  ),
                ),
              Positioned(
                left: 0,
                right: 0,
                bottom: 28,
                child: Center(
                  child: FloatingActionButton.large(
                    onPressed: busy ? null : (widget.mode == CaptureMode.photo ? _takePhoto : _toggleVideo),
                    child: busy
                        ? const CircularProgressIndicator()
                        : Icon(controller.value.isRecordingVideo ? Icons.stop : widget.mode == CaptureMode.photo ? Icons.camera_alt : Icons.fiber_manual_record),
                  ),
                ),
              ),
            ],
          );
        },
      ),
    );
  }

  Future<void> _takePhoto() async {
    final controller = camera;
    if (controller == null || !controller.value.isInitialized) return;
    setState(() => busy = true);
    try {
      final file = await controller.takePicture();
      final bytes = await file.readAsBytes();
      if (mounted) Navigator.of(context).pop(CapturedMedia(bytes: bytes, name: file.name));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> _toggleVideo() async {
    final controller = camera;
    if (controller == null || !controller.value.isInitialized) return;
    if (!controller.value.isRecordingVideo) {
      await controller.startVideoRecording();
      setState(() => recordingStarted = DateTime.now());
      return;
    }
    final started = recordingStarted;
    final elapsed = started == null ? Duration.zero : DateTime.now().difference(started);
    if (elapsed.inMilliseconds < widget.minimumSeconds * 1000) {
      final remaining = widget.minimumSeconds - elapsed.inMilliseconds / 1000;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Keep recording for ${remaining.ceil()} more second${remaining.ceil() == 1 ? '' : 's'}.')));
      return;
    }
    setState(() => busy = true);
    try {
      final file = await controller.stopVideoRecording();
      final bytes = await file.readAsBytes();
      if (mounted) Navigator.of(context).pop(CapturedMedia(bytes: bytes, name: file.name));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }
}

class EvidenceQueuePage extends StatelessWidget {
  const EvidenceQueuePage({super.key, required this.session});
  final ForgeSessionController session;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Row(
          children: [
            Expanded(child: Text('Evidence queue', style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800))),
            StreamBuilder<List<ConnectivityResult>>(
              stream: Connectivity().onConnectivityChanged,
              builder: (context, snapshot) {
                final results = snapshot.data ?? const <ConnectivityResult>[];
                final online = results.isNotEmpty && !results.contains(ConnectivityResult.none);
                return StatusPill(label: online ? 'NETWORK AVAILABLE' : 'OFFLINE / UNKNOWN', icon: online ? Icons.cloud_done_outlined : Icons.cloud_off_outlined);
              },
            ),
          ],
        ),
        const SizedBox(height: 8),
        const Text('Session-local candidates only. Backend custody admission and production signing are not implemented by this client build.'),
        const SizedBox(height: 18),
        if (session.items.isEmpty)
          const EmptyQueue()
        else
          ...session.items.map((item) => Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: Card(
                  child: Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Icon(item.mediaKind == 'video' ? Icons.videocam_outlined : Icons.image_outlined),
                            const SizedBox(width: 10),
                            Expanded(child: Text(item.originalName, style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w700))),
                            const StatusPill(label: 'LOCAL / UNSEALED', icon: Icons.pending_outlined),
                          ],
                        ),
                        const SizedBox(height: 10),
                        Text('${item.requirement.phase} · ${item.requirement.view}'),
                        Text('${item.assignment.manufacturer} · ${item.assignment.model} · ${item.byteLength} bytes'),
                        const SizedBox(height: 8),
                        SelectableText('Asset SHA-256  ${item.assetSha256}', style: Theme.of(context).textTheme.bodySmall),
                        SelectableText('Envelope SHA-256  ${item.envelopeSha256}', style: Theme.of(context).textTheme.bodySmall),
                        const SizedBox(height: 8),
                        Align(
                          alignment: Alignment.centerRight,
                          child: TextButton.icon(onPressed: () => session.remove(item.id), icon: const Icon(Icons.delete_outline), label: const Text('Remove')),
                        ),
                      ],
                    ),
                  ),
                ),
              )),
      ],
    );
  }
}

class SafetyPage extends StatelessWidget {
  const SafetyPage({super.key});

  @override
  Widget build(BuildContext context) {
    const rules = [
      ('Capture permission first', 'Required site/customer permission must exist before contribution.'),
      ('No manufactured faults', 'Never create a fault or hazardous condition just to obtain training data.'),
      ('Stay within qualification', 'Technicians must not perform work outside their normal qualification or company procedures.'),
      ('Protect identities and secrets', 'Avoid names, addresses, faces, plates, credentials, confidential screens and unrelated personal data.'),
      ('Professional judgment wins', 'Experimental model output never overrides technician safety procedure or professional judgment.'),
      ('Independent ground truth', 'Safety-critical labels require independent review; technicians do not independently validate their own episodes.'),
    ];
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text('Safety & rights gate', style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800)),
        const SizedBox(height: 8),
        const Text('These controls are product behavior, not optional legal copy.'),
        const SizedBox(height: 18),
        ...rules.map((rule) => Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: Card(child: ListTile(leading: const Icon(Icons.verified_user_outlined), title: Text(rule.$1, style: const TextStyle(fontWeight: FontWeight.w700)), subtitle: Text(rule.$2))),
            )),
      ],
    );
  }
}

class ForgeSessionController extends ChangeNotifier {
  CaptureAssignment? assignment;
  final List<QueuedEvidence> _items = [];
  List<QueuedEvidence> get items => List.unmodifiable(_items);

  void loadAssignment(CaptureAssignment value) {
    value.validate();
    assignment = value;
    _items.clear();
    notifyListeners();
  }

  void clearAssignment() {
    assignment = null;
    _items.clear();
    notifyListeners();
  }

  QueuedEvidence addCandidate({
    required Uint8List bytes,
    required String originalName,
    required String mediaKind,
    required CaptureRequirement requirement,
    required bool permissionConfirmed,
    required bool safetyConfirmed,
    required bool qualifiedTechnicianConfirmed,
    required bool deenergizedConfirmed,
  }) {
    final active = assignment;
    if (active == null) throw StateError('capture_assignment_required');
    if (bytes.isEmpty) throw StateError('asset_empty');
    final assetSha = sha256.convert(bytes).toString();
    final created = DateTime.now().toUtc();
    final id = '${created.microsecondsSinceEpoch}-${assetSha.substring(0, 12)}';
    final candidate = LocalEvidenceCandidate(
      evidenceId: id,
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
    );
    candidate.validate();
    final item = QueuedEvidence(
      id: id,
      bytes: bytes,
      originalName: originalName,
      mediaKind: mediaKind,
      byteLength: bytes.length,
      assetSha256: assetSha,
      envelopeSha256: candidate.envelopeSha256(),
      assignment: active,
      requirement: requirement,
      candidate: candidate,
    );
    _items.insert(0, item);
    notifyListeners();
    return item;
  }

  void remove(String id) {
    _items.removeWhere((item) => item.id == id);
    notifyListeners();
  }
}

class QueuedEvidence {
  const QueuedEvidence({
    required this.id,
    required this.bytes,
    required this.originalName,
    required this.mediaKind,
    required this.byteLength,
    required this.assetSha256,
    required this.envelopeSha256,
    required this.assignment,
    required this.requirement,
    required this.candidate,
  });

  final String id;
  final Uint8List bytes;
  final String originalName;
  final String mediaKind;
  final int byteLength;
  final String assetSha256;
  final String envelopeSha256;
  final CaptureAssignment assignment;
  final CaptureRequirement requirement;
  final LocalEvidenceCandidate candidate;
}

class CapturedMedia {
  const CapturedMedia({required this.bytes, required this.name});
  final Uint8List bytes;
  final String name;
}

class ProtocolChecklist extends StatelessWidget {
  const ProtocolChecklist({super.key, required this.items});
  final List<QueuedEvidence> items;

  @override
  Widget build(BuildContext context) {
    final completed = {for (final item in items) (item.requirement.phase, item.requirement.view)};
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('V9 protocol checklist', style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w700)),
            const SizedBox(height: 8),
            ...ForgeFieldProtocol.requirements.map((item) {
              final done = completed.contains((item.phase, item.view));
              return ListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                leading: Icon(done ? Icons.check_circle : item.mandatory ? Icons.radio_button_unchecked : Icons.remove_circle_outline),
                title: Text('${item.phase} · ${item.view}'),
                subtitle: Text(item.mandatory ? item.description : 'Optional · ${item.description}'),
              );
            }),
          ],
        ),
      ),
    );
  }
}

class AssignmentCard extends StatelessWidget {
  const AssignmentCard({super.key, required this.assignment});
  final CaptureAssignment assignment;

  @override
  Widget build(BuildContext context) => Card(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Row(children: [Icon(Icons.verified_outlined), SizedBox(width: 8), Text('V9 assignment structurally verified')]),
              const SizedBox(height: 10),
              Text('Assignment: ${assignment.assignmentId}'),
              Text('Organization: ${assignment.organizationId}'),
              Text('Technician: ${assignment.technicianId}'),
              Text('Site: ${assignment.siteId}'),
              Text('Equipment: ${assignment.manufacturer} ${assignment.model}'),
              SelectableText('Protocol: ${assignment.protocolDigest}', style: Theme.of(context).textTheme.bodySmall),
            ],
          ),
        ),
      );
}

class ActionCard extends StatelessWidget {
  const ActionCard({super.key, required this.title, required this.subtitle, required this.icon, this.action});
  final String title;
  final String subtitle;
  final IconData icon;
  final VoidCallback? action;

  @override
  Widget build(BuildContext context) => Card(
        child: InkWell(
          onTap: action,
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Icon(icon, size: 30),
              const SizedBox(height: 20),
              Text(title, style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w700)),
              const SizedBox(height: 6),
              Text(subtitle),
            ]),
          ),
        ),
      );
}

class TrustRow extends StatelessWidget {
  const TrustRow({super.key, required this.icon, required this.title});
  final IconData icon;
  final String title;

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 7),
        child: Row(children: [Icon(icon, size: 20), const SizedBox(width: 10), Expanded(child: Text(title))]),
      );
}

class StatusPill extends StatelessWidget {
  const StatusPill({super.key, required this.label, required this.icon});
  final String label;
  final IconData icon;

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        decoration: BoxDecoration(border: Border.all(color: Theme.of(context).colorScheme.outlineVariant), borderRadius: BorderRadius.circular(999)),
        child: Row(mainAxisSize: MainAxisSize.min, children: [Icon(icon, size: 15), const SizedBox(width: 6), Text(label, style: Theme.of(context).textTheme.labelSmall)]),
      );
}

class EmptyQueue extends StatelessWidget {
  const EmptyQueue({super.key});

  @override
  Widget build(BuildContext context) => Card(
        child: Padding(
          padding: const EdgeInsets.all(32),
          child: Column(children: [
            const Icon(Icons.inventory_2_outlined, size: 48),
            const SizedBox(height: 12),
            Text('No local evidence candidates yet.', style: Theme.of(context).textTheme.titleMedium),
          ]),
        ),
      );
}
