import 'dart:async';
import 'dart:typed_data';

import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:crypto/crypto.dart';
import 'package:file_selector/file_selector.dart' as fs;
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'app.dart'
    show CameraCapturePage, CaptureMode, CapturedMedia, SafetyPage, StatusPill;
import 'domain/field_custody_contract.dart';
import 'network/custody_api.dart';
import 'network/custody_sync_engine.dart';
import 'network/device_activation.dart';
import 'security/device_secrets.dart';
import 'storage/encrypted_evidence_store.dart';

Future<void> runUniversalForgeRuntime() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    final controller = await ForgeRuntimeController.create();
    runApp(UniversalForgeRuntime(controller: controller));
  } catch (error) {
    runApp(ForgeFailClosedStartup(error: error));
  }
}

class UniversalForgeRuntime extends StatefulWidget {
  const UniversalForgeRuntime({super.key, required this.controller});

  final ForgeRuntimeController controller;

  @override
  State<UniversalForgeRuntime> createState() => _UniversalForgeRuntimeState();
}

class _UniversalForgeRuntimeState extends State<UniversalForgeRuntime> {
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
      home: RuntimeShell(controller: widget.controller),
    );
  }
}

class ForgeFailClosedStartup extends StatelessWidget {
  const ForgeFailClosedStartup({super.key, required this.error});

  final Object error;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      theme: ThemeData.dark(useMaterial3: true),
      home: Scaffold(
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                const Icon(Icons.gpp_bad_outlined, size: 56),
                const SizedBox(height: 12),
                const Text(
                  'MUSITU FORGE failed closed',
                  style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800),
                ),
                const SizedBox(height: 8),
                const Text(
                  'The encrypted local custody store could not be initialized. Capture is disabled.',
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 12),
                SelectableText(error.toString(), textAlign: TextAlign.center),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class RuntimeShell extends StatefulWidget {
  const RuntimeShell({super.key, required this.controller});

  final ForgeRuntimeController controller;

  @override
  State<RuntimeShell> createState() => _RuntimeShellState();
}

class _RuntimeShellState extends State<RuntimeShell> {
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
          AuthorityPage(
            controller: widget.controller,
            onReady: () => _navigate(1),
          ),
          RuntimeCapturePage(
            controller: widget.controller,
            onQueued: () => _navigate(2),
          ),
          RuntimeEvidencePage(controller: widget.controller),
          const SafetyPage(),
        ];
        return LayoutBuilder(
          builder: (context, constraints) {
            final wide = constraints.maxWidth >= 900;
            final body = SafeArea(
              child: Column(
                children: [
                  RuntimeBanner(controller: widget.controller),
                  Expanded(child: pages[index]),
                ],
              ),
            );
            if (!wide) {
              return Scaffold(
                body: body,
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
                  Expanded(child: body),
                ],
              ),
            );
          },
        );
      },
    );
  }

  void _navigate(int value) => setState(() => index = value);
}

class RuntimeBanner extends StatelessWidget {
  const RuntimeBanner({super.key, required this.controller});

  final ForgeRuntimeController controller;

  @override
  Widget build(BuildContext context) {
    final authorityIcon = controller.authorityRevoked
        ? Icons.gpp_bad_outlined
        : controller.hasCurrentOnlineAuthority
            ? Icons.cloud_done_outlined
            : Icons.cloud_off_outlined;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 10),
      color: Theme.of(context).colorScheme.surfaceContainerHigh,
      child: Wrap(
        spacing: 12,
        runSpacing: 6,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Text(
            'MUSITU FORGE',
            style: Theme.of(context).textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w800),
          ),
          const StatusPill(label: 'UNIVERSAL CLIENT ALPHA', icon: Icons.devices_other),
          StatusPill(
            label: controller.assignment == null ? 'CAPTURE LOCKED' : 'SIGNED ASSIGNMENT',
            icon: controller.assignment == null ? Icons.lock_outline : Icons.verified_outlined,
          ),
          StatusPill(
            label: controller.authorityStatusLabel,
            icon: authorityIcon,
          ),
          const StatusPill(label: 'NOT PRODUCTION AUTHORIZED', icon: Icons.shield_outlined),
        ],
      ),
    );
  }
}

class AuthorityPage extends StatefulWidget {
  const AuthorityPage({super.key, required this.controller, required this.onReady});

  final ForgeRuntimeController controller;
  final VoidCallback onReady;

  @override
  State<AuthorityPage> createState() => _AuthorityPageState();
}

class _AuthorityPageState extends State<AuthorityPage> {
  final activationCode = TextEditingController();
  late final TextEditingController deviceLabel;
  bool obscureCode = true;

  @override
  void initState() {
    super.initState();
    deviceLabel = TextEditingController(
      text: 'FORGE ${kIsWeb ? 'web' : defaultTargetPlatform.name}',
    );
  }

  @override
  void dispose() {
    activationCode.dispose();
    deviceLabel.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text(
          'Device authority',
          style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800),
        ),
        const SizedBox(height: 8),
        const Text(
          'Capture uses a signed V9 assignment. Current online authorization is a separate cryptographically verified status and is never inferred from connectivity alone.',
        ),
        const SizedBox(height: 18),
        if (!controller.backendConfigured)
          Card(
            child: ListTile(
              leading: const Icon(Icons.lock_outline),
              title: const Text('Backend transport disabled'),
              subtitle: SelectableText(
                controller.configError ?? 'FORGE API configuration is unavailable.',
              ),
            ),
          )
        else
          Card(
            child: Padding(
              padding: const EdgeInsets.all(18),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  TextField(
                    controller: deviceLabel,
                    decoration: const InputDecoration(
                      labelText: 'Device label',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: activationCode,
                    obscureText: obscureCode,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: InputDecoration(
                      labelText: 'One-time activation code',
                      border: const OutlineInputBorder(),
                      suffixIcon: IconButton(
                        onPressed: () => setState(() => obscureCode = !obscureCode),
                        icon: Icon(
                          obscureCode ? Icons.visibility_outlined : Icons.visibility_off_outlined,
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  FilledButton.icon(
                    onPressed: controller.busy ? null : _activate,
                    icon: const Icon(Icons.key_outlined),
                    label: const Text('Activate & fetch signed assignments'),
                  ),
                  if (controller.busy) ...[
                    const SizedBox(height: 12),
                    const LinearProgressIndicator(),
                  ],
                ],
              ),
            ),
          ),
        if (controller.lastError != null) ...[
          const SizedBox(height: 12),
          Text(
            controller.lastError!,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        ],
        if (controller.assignments.isNotEmpty) ...[
          const SizedBox(height: 18),
          Text(
            'Verified assignments',
            style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 10),
          ...controller.assignments.map(
            (assignment) => Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: Card(
                child: ListTile(
                  leading: const Icon(Icons.assignment_turned_in_outlined),
                  title: Text('${assignment.manufacturer} ${assignment.model}'),
                  subtitle: Text(
                    '${assignment.assignmentId}\n${assignment.siteId} · ${assignment.technicianId}',
                  ),
                  isThreeLine: true,
                  trailing: assignment.assignmentId == controller.assignment?.assignmentId
                      ? const Icon(Icons.check_circle)
                      : const Icon(Icons.chevron_right),
                  onTap: () async {
                    final selected = await controller.selectAssignment(assignment);
                    if (!mounted) return;
                    if (selected && controller.assignment != null) widget.onReady();
                  },
                ),
              ),
            ),
          ),
        ],
        if (controller.assignment != null || controller.authorityRevoked) ...[
          const SizedBox(height: 18),
          Card(
            child: ListTile(
              leading: Icon(
                controller.authorityRevoked
                    ? Icons.gpp_bad_outlined
                    : controller.hasCurrentOnlineAuthority
                        ? Icons.cloud_done_outlined
                        : Icons.cloud_off_outlined,
              ),
              title: Text(controller.authorityStatusLabel),
              subtitle: Text(controller.authorityStatusDescription),
              trailing: controller.assignment == null
                  ? null
                  : IconButton(
                      tooltip: 'Refresh signed authority status',
                      onPressed: () {
                        controller.refreshAuthorityStatus();
                      },
                      icon: const Icon(Icons.refresh),
                    ),
            ),
          ),
        ],
        const SizedBox(height: 18),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const _TrustLine('Activation codes are never persisted.'),
                const _TrustLine('Access tokens are stored only in platform secure storage and are time-limited.'),
                const _TrustLine('Assignments must match the exact V9 capture-protocol digest.'),
                const _TrustLine('Offline signed assignments are snapshots, not current online authorization.'),
                const _TrustLine('Verified online revocation locks capture and transfer without deleting encrypted local evidence.'),
                SelectableText(
                  ForgeFieldProtocol.digest,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Future<void> _activate() async {
    final ok = await widget.controller.activateDevice(
      activationCode: activationCode.text,
      deviceLabel: deviceLabel.text,
    );
    if (!mounted) return;
    if (ok) activationCode.clear();
    if (ok && widget.controller.assignment != null) widget.onReady();
  }
}

class RuntimeCapturePage extends StatefulWidget {
  const RuntimeCapturePage({super.key, required this.controller, required this.onQueued});

  final ForgeRuntimeController controller;
  final VoidCallback onQueued;

  @override
  State<RuntimeCapturePage> createState() => _RuntimeCapturePageState();
}

class _RuntimeCapturePageState extends State<RuntimeCapturePage> {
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
          'Guided capture',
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
                      'Minimum sequence duration: ${requirement.minimumSeconds.toStringAsFixed(0)} seconds',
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
                        label: const Text('Record video'),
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
    await _queue(
      await file.readAsBytes(),
      file.name,
      requirement.mediaKind == 'image' ? 'image' : 'video',
    );
  }

  Future<void> _capturePhoto() async {
    if (!_gatesPass()) return;
    if (!await _authorityGate()) return;
    final captured = await Navigator.of(context).push<CapturedMedia>(
      MaterialPageRoute(
        builder: (_) => const CameraCapturePage(mode: CaptureMode.photo),
      ),
    );
    if (captured != null) await _queue(captured.bytes, captured.name, 'image');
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
    if (captured != null) await _queue(captured.bytes, captured.name, 'video');
  }

  Future<void> _queue(Uint8List bytes, String name, String mediaKind) async {
    setState(() => busy = true);
    try {
      final queued = await widget.controller.queueEvidence(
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
      _message('Encrypted locally: ${queued.assetSha256.substring(0, 16)}…');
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

class RuntimeEvidencePage extends StatelessWidget {
  const RuntimeEvidencePage({super.key, required this.controller});

  final ForgeRuntimeController controller;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Row(
          children: [
            Expanded(
              child: Text(
                'Encrypted evidence ledger',
                style: Theme.of(context).textTheme.headlineMedium?.copyWith(fontWeight: FontWeight.w800),
              ),
            ),
            StreamBuilder<List<ConnectivityResult>>(
              stream: Connectivity().onConnectivityChanged,
              builder: (context, snapshot) {
                final values = snapshot.data ?? const <ConnectivityResult>[];
                final online = values.isNotEmpty && !values.contains(ConnectivityResult.none);
                return StatusPill(
                  label: online ? 'NETWORK AVAILABLE' : 'OFFLINE / UNKNOWN',
                  icon: online ? Icons.cloud_done_outlined : Icons.cloud_off_outlined,
                );
              },
            ),
          ],
        ),
        const SizedBox(height: 8),
        const Text(
          'Local media and manifests are encrypted at rest. A record becomes SERVER_SEALED only after the server independently revalidates authority and its receipt verifies against the pinned custody authority key.',
        ),
        const SizedBox(height: 14),
        Wrap(
          spacing: 10,
          runSpacing: 10,
          children: [
            FilledButton.icon(
              onPressed: controller.canAttemptSync ? controller.syncPending : null,
              icon: const Icon(Icons.sync),
              label: const Text('Sync pending'),
            ),
            OutlinedButton.icon(
              onPressed: controller.busy ? null : controller.refreshQueue,
              icon: const Icon(Icons.refresh),
              label: const Text('Refresh'),
            ),
          ],
        ),
        if (controller.busy) ...[
          const SizedBox(height: 12),
          const LinearProgressIndicator(),
        ],
        if (controller.lastError != null) ...[
          const SizedBox(height: 10),
          Text(
            controller.lastError!,
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        ],
        const SizedBox(height: 16),
        if (controller.queue.isEmpty)
          const Card(
            child: Padding(
              padding: EdgeInsets.all(24),
              child: Text('No encrypted evidence is queued on this device.'),
            ),
          )
        else
          ...controller.queue.map(
            (item) => Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(
                            item.isCommitted
                                ? Icons.verified_user_outlined
                                : Icons.enhanced_encryption_outlined,
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Text(
                              item.evidenceId,
                              style: const TextStyle(fontWeight: FontWeight.w700),
                            ),
                          ),
                          StatusPill(
                            label: item.state,
                            icon: item.isCommitted ? Icons.verified : Icons.pending_outlined,
                          ),
                        ],
                      ),
                      const SizedBox(height: 8),
                      Text(
                        '${item.byteLength} bytes · chunks ${item.nextChunkIndex}/${item.chunkCount}',
                      ),
                      SelectableText(
                        'Asset SHA-256  ${item.assetSha256}',
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                      SelectableText(
                        'Envelope SHA-256  ${item.envelopeSha256}',
                        style: Theme.of(context).textTheme.bodySmall,
                      ),
                      if (item.receiptSha256 != null)
                        SelectableText(
                          'Receipt SHA-256  ${item.receiptSha256}',
                          style: Theme.of(context).textTheme.bodySmall,
                        ),
                      if (item.lastError != null) ...[
                        const SizedBox(height: 6),
                        Text(
                          item.lastError!,
                          style: TextStyle(color: Theme.of(context).colorScheme.error),
                        ),
                      ],
                    ],
                  ),
                ),
              ),
            ),
          ),
      ],
    );
  }
}

enum AuthorityFreshnessState {
  noAssignment,
  checking,
  onlineCurrent,
  offlineSnapshot,
  revoked,
}

class ForgeRuntimeController extends ChangeNotifier {
  ForgeRuntimeController._({
    required this.secrets,
    required this.store,
    required this.config,
    required this.configError,
    required this.api,
    required this.activation,
    required this.syncEngine,
  });

  static const Duration authorityFreshnessWindow = Duration(minutes: 2);
  static const Duration authorityPollInterval = Duration(seconds: 30);

  static Future<ForgeRuntimeController> create() async {
    final secrets = DeviceSecrets();
    final store = await EncryptedEvidenceStore.open(keyProvider: secrets);
    ForgeApiConfig? config;
    String? configError;
    ForgeCustodyApi? api;
    DeviceActivationClient? activation;
    CustodySyncEngine? syncEngine;
    try {
      config = ForgeApiConfig.fromEnvironment();
      api = ForgeCustodyApi(config: config, secrets: secrets);
      activation = DeviceActivationClient(config: config, secrets: secrets);
      syncEngine = CustodySyncEngine(store: store, api: api);
    } catch (error) {
      configError = error.toString();
    }
    final controller = ForgeRuntimeController._(
      secrets: secrets,
      store: store,
      config: config,
      configError: configError,
      api: api,
      activation: activation,
      syncEngine: syncEngine,
    );
    await controller.refreshQueue(notify: false);
    return controller;
  }

  final DeviceSecrets secrets;
  final EncryptedEvidenceStore store;
  final ForgeApiConfig? config;
  final String? configError;
  final ForgeCustodyApi? api;
  final DeviceActivationClient? activation;
  final CustodySyncEngine? syncEngine;

  CaptureAssignment? assignment;
  List<CaptureAssignment> assignments = const [];
  List<EvidenceQueueSnapshot> queue = const [];
  VerifiedAuthorityStatus? authorityStatus;
  AuthorityFreshnessState authorityState = AuthorityFreshnessState.noAssignment;
  String? authorityError;
  String? lastError;
  bool busy = false;
  Timer? _authorityTimer;
  Future<bool>? _authorityRefreshFuture;

  bool get backendConfigured => config != null && api != null && activation != null;
  bool get authorityRevoked => authorityState == AuthorityFreshnessState.revoked;

  bool get hasCurrentOnlineAuthority {
    final status = authorityStatus;
    if (authorityState != AuthorityFreshnessState.onlineCurrent ||
        status == null ||
        status.revoked) {
      return false;
    }
    final now = DateTime.now().toUtc();
    if (status.checkedAt.isAfter(now)) {
      return status.checkedAt.difference(now) <= const Duration(minutes: 1);
    }
    return now.difference(status.checkedAt) <= authorityFreshnessWindow;
  }

  bool get canAttemptSync =>
      backendConfigured && !busy && assignment != null && !authorityRevoked;

  String get authorityStatusLabel {
    if (authorityRevoked) return 'VERIFIED AUTHORITY REVOKED';
    if (authorityState == AuthorityFreshnessState.checking) return 'AUTHORITY CHECKING';
    if (hasCurrentOnlineAuthority) return 'ONLINE AUTHORITY CURRENT';
    if (assignment != null) return 'SIGNED ASSIGNMENT · OFFLINE SNAPSHOT';
    return 'NO ACTIVE ASSIGNMENT';
  }

  String get authorityStatusDescription {
    if (authorityRevoked) {
      return 'A signed online authority response revoked or deactivated the selected assignment. New capture and transfer are locked; existing encrypted local evidence is retained.';
    }
    if (hasCurrentOnlineAuthority) {
      final checked = authorityStatus?.checkedAt.toIso8601String() ?? 'unknown';
      return 'Signed online authority verified at $checked. The server will still independently revalidate authority during transfer and sealing.';
    }
    if (assignment != null) {
      final detail = authorityError == null ? '' : ' Last refresh: $authorityError.';
      return 'The signed assignment may support LOCAL_UNSEALED offline capture under existing safety/privacy gates, but this state is not current online authorization.$detail';
    }
    return authorityError ?? 'Select a verified signed assignment.';
  }

  Future<bool> activateDevice({
    required String activationCode,
    required String deviceLabel,
  }) async {
    final activationClient = activation;
    final custodyApi = api;
    if (activationClient == null || custodyApi == null) {
      lastError = configError ?? 'backend_transport_not_configured';
      notifyListeners();
      return false;
    }
    _setBusy(true);
    try {
      final session = await activationClient.activate(
        activationCode: activationCode,
        deviceLabel: deviceLabel,
      );
      final fetched = await custodyApi.fetchAssignments(
        technicianId: session.technicianId,
      );
      assignments = List.unmodifiable(fetched);
      authorityStatus = null;
      authorityError = null;
      if (fetched.length == 1) {
        assignment = fetched.single;
        authorityState = AuthorityFreshnessState.offlineSnapshot;
        _armAuthorityPolling();
        await refreshAuthorityStatus(background: true);
      } else {
        assignment = null;
        authorityState = AuthorityFreshnessState.noAssignment;
        _authorityTimer?.cancel();
      }
      lastError = null;
      return true;
    } catch (error) {
      assignments = const [];
      assignment = null;
      authorityStatus = null;
      authorityState = AuthorityFreshnessState.noAssignment;
      authorityError = null;
      _authorityTimer?.cancel();
      lastError = error.toString();
      return false;
    } finally {
      _setBusy(false);
    }
  }

  Future<bool> selectAssignment(CaptureAssignment value) async {
    value.validate();
    if (!assignments.any((item) => item.assignmentId == value.assignmentId)) {
      throw StateError('assignment_not_in_verified_batch');
    }
    assignment = value;
    authorityStatus = null;
    authorityError = 'online_authority_not_yet_verified';
    authorityState = AuthorityFreshnessState.offlineSnapshot;
    lastError = null;
    _armAuthorityPolling();
    notifyListeners();
    await refreshAuthorityStatus(background: true);
    return assignment?.assignmentId == value.assignmentId && !authorityRevoked;
  }

  Future<bool> refreshAuthorityStatus({bool background = false}) {
    final inFlight = _authorityRefreshFuture;
    if (inFlight != null) return inFlight;
    final future = _refreshAuthorityStatus(background: background);
    _authorityRefreshFuture = future;
    future.whenComplete(() {
      if (identical(_authorityRefreshFuture, future)) {
        _authorityRefreshFuture = null;
      }
    });
    return future;
  }

  Future<bool> _refreshAuthorityStatus({required bool background}) async {
    final current = assignment;
    if (current == null) {
      if (!authorityRevoked) authorityState = AuthorityFreshnessState.noAssignment;
      notifyListeners();
      return false;
    }
    final custodyApi = api;
    if (custodyApi == null) {
      authorityState = AuthorityFreshnessState.offlineSnapshot;
      authorityError = configError ?? 'backend_transport_not_configured';
      notifyListeners();
      return false;
    }
    if (!background) {
      authorityState = AuthorityFreshnessState.checking;
      notifyListeners();
    }

    try {
      final status = await custodyApi.fetchAuthorityStatus(
        technicianId: current.technicianId,
        assignmentId: current.assignmentId,
      );
      if (assignment?.assignmentId != current.assignmentId) {
        return false;
      }
      authorityStatus = status;
      if (status.revoked) {
        _applyVerifiedRevocation(current, status);
        return false;
      }

      final now = DateTime.now().toUtc();
      final stale = status.checkedAt.isAfter(now)
          ? status.checkedAt.difference(now) > const Duration(minutes: 1)
          : now.difference(status.checkedAt) > authorityFreshnessWindow;
      if (stale) {
        authorityState = AuthorityFreshnessState.offlineSnapshot;
        authorityError = 'verified_authority_status_stale';
        return false;
      }

      authorityState = AuthorityFreshnessState.onlineCurrent;
      authorityError = null;
      return true;
    } catch (error) {
      if (assignment?.assignmentId == current.assignmentId && !authorityRevoked) {
        authorityState = AuthorityFreshnessState.offlineSnapshot;
        authorityError = error.toString();
      }
      return false;
    } finally {
      notifyListeners();
    }
  }

  void _applyVerifiedRevocation(
    CaptureAssignment current,
    VerifiedAuthorityStatus status,
  ) {
    authorityStatus = status;
    authorityState = AuthorityFreshnessState.revoked;
    authorityError = 'cryptographically_verified_online_revocation';
    assignments = List.unmodifiable(
      assignments.where((item) => item.assignmentId != current.assignmentId),
    );
    assignment = null;
    _authorityTimer?.cancel();
  }

  void _armAuthorityPolling() {
    _authorityTimer?.cancel();
    if (assignment == null) return;
    _authorityTimer = Timer.periodic(authorityPollInterval, (_) {
      if (assignment == null || authorityRevoked) {
        _authorityTimer?.cancel();
        return;
      }
      unawaited(refreshAuthorityStatus(background: true));
    });
  }

  Future<bool> prepareLocalCapture() async {
    if (assignment == null || authorityRevoked) return false;
    await refreshAuthorityStatus(background: true);
    return assignment != null && !authorityRevoked;
  }

  Future<EvidenceQueueSnapshot> queueEvidence({
    required Uint8List bytes,
    required String originalName,
    required String mediaKind,
    required CaptureRequirement requirement,
    required bool permissionConfirmed,
    required bool safetyConfirmed,
    required bool qualifiedTechnicianConfirmed,
    required bool deenergizedConfirmed,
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
    final candidate = LocalEvidenceCandidate(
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
    );
    candidate.validate();
    final result = await store.put(candidate: candidate, mediaBytes: bytes);
    await refreshQueue(notify: false);
    notifyListeners();
    return result;
  }

  Future<void> refreshQueue({bool notify = true}) async {
    queue = List.unmodifiable(await store.all());
    if (notify) notifyListeners();
  }

  /// Clears all assignment authority after the server revoked this device's
  /// session. Encrypted local evidence is kept.
  void applyRemoteSessionRevocation() {
    assignments = const [];
    assignment = null;
    authorityStatus = null;
    authorityState = AuthorityFreshnessState.noAssignment;
    authorityError = 'device_session_revoked';
    lastError = null;
    notifyListeners();
  }

  Future<void> syncPending() async {
    final engine = syncEngine;
    if (engine == null) {
      lastError = configError ?? 'backend_transport_not_configured';
      notifyListeners();
      return;
    }
    if (assignment == null) {
      lastError = authorityRevoked
          ? 'verified_authority_revoked_transfer_blocked'
          : 'selected_assignment_required_for_transfer';
      notifyListeners();
      return;
    }
    _setBusy(true);
    try {
      final currentOnline = await refreshAuthorityStatus(background: true);
      if (!currentOnline || !hasCurrentOnlineAuthority) {
        lastError = authorityRevoked
            ? 'verified_authority_revoked_transfer_blocked'
            : 'current_online_authority_required_for_transfer';
        return;
      }
      await engine.syncPending();
      lastError = null;
      await refreshQueue(notify: false);
    } catch (error) {
      lastError = error.toString();
    } finally {
      _setBusy(false);
    }
  }

  void _setBusy(bool value) {
    busy = value;
    notifyListeners();
  }

  Future<void> shutdown() async {
    _authorityTimer?.cancel();
    api?.close();
    activation?.close();
    await store.close();
  }
}

class _TrustLine extends StatelessWidget {
  const _TrustLine(this.text);

  final String text;

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.only(bottom: 8),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Icon(Icons.verified_outlined, size: 18),
            const SizedBox(width: 8),
            Expanded(child: Text(text)),
          ],
        ),
      );
}
