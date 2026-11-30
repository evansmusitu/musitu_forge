import 'package:flutter/material.dart';

import 'field_episode_panel.dart';
import 'review_status_panel.dart';
import 'runtime_app.dart'
    show AuthorityFreshnessState, ForgeFailClosedStartup, ForgeRuntimeController;
import 'runtime_app_v2.dart' show SecureRuntimeShell;

Future<void> runUniversalForgeRuntimeV3() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    final controller = await ForgeRuntimeController.create();
    runApp(UniversalForgeRuntimeV3(controller: controller));
  } catch (error) {
    runApp(ForgeFailClosedStartup(error: error));
  }
}

class UniversalForgeRuntimeV3 extends StatefulWidget {
  const UniversalForgeRuntimeV3({super.key, required this.controller});

  final ForgeRuntimeController controller;

  @override
  State<UniversalForgeRuntimeV3> createState() => _UniversalForgeRuntimeV3State();
}

class _UniversalForgeRuntimeV3State extends State<UniversalForgeRuntimeV3> {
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
        cardTheme: const CardThemeData(
          margin: EdgeInsets.zero,
          clipBehavior: Clip.antiAlias,
        ),
      ),
      home: _ReviewAwareShell(controller: widget.controller),
    );
  }
}

class _ReviewAwareShell extends StatelessWidget {
  const _ReviewAwareShell({required this.controller});

  final ForgeRuntimeController controller;

  @override
  Widget build(BuildContext context) {
    return Stack(
      children: [
        SecureRuntimeShell(controller: controller),
        Positioned(
          right: 16,
          bottom: 88,
          child: SafeArea(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.end,
              children: [
                FloatingActionButton.extended(
                  heroTag: 'device-session-revoke',
                  onPressed: controller.config == null
                      ? null
                      : () => _revokeDeviceSession(context),
                  icon: const Icon(Icons.logout),
                  label: const Text('Revoke session'),
                ),
                const SizedBox(height: 10),
                FloatingActionButton.extended(
                  heroTag: 'field-episode-workflow',
                  onPressed: () => _openFieldEpisode(context),
                  icon: const Icon(Icons.build_circle_outlined),
                  label: const Text('Field episode'),
                ),
                const SizedBox(height: 10),
                FloatingActionButton.extended(
                  heroTag: 'review-custody-status',
                  onPressed: () => _openReviewStatus(context),
                  icon: const Icon(Icons.fact_check_outlined),
                  label: const Text('Review custody'),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Future<void> _revokeDeviceSession(BuildContext context) async {
    final activation = controller.activation;
    if (activation == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Backend transport is not configured.')),
      );
      return;
    }
    final confirmed = await showDialog<bool>(
          context: context,
          builder: (dialogContext) => AlertDialog(
            title: const Text('Revoke this device session?'),
            content: const Text(
              'This revokes only this device bearer and locks assignment-backed capture/transfer. Existing encrypted local evidence and the queue encryption key are retained.',
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: const Text('Cancel'),
              ),
              FilledButton(
                onPressed: () => Navigator.of(dialogContext).pop(true),
                child: const Text('Revoke session'),
              ),
            ],
          ),
        ) ??
        false;
    if (!confirmed) return;

    try {
      await activation.revokeCurrentSession();
      controller.assignments = const [];
      controller.assignment = null;
      controller.authorityStatus = null;
      controller.authorityState = AuthorityFreshnessState.noAssignment;
      controller.authorityError = 'device_session_revoked';
      controller.lastError = null;
      controller.notifyListeners();
      if (!context.mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text(
            'Device session revoked. Encrypted local evidence was retained.',
          ),
        ),
      );
    } catch (error) {
      if (!context.mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            'Session revocation was not confirmed; the local bearer was retained for retry. $error',
          ),
        ),
      );
    }
  }

  Future<void> _openFieldEpisode(BuildContext context) async {
    await Navigator.of(context).push<void>(
      MaterialPageRoute(
        builder: (context) => FieldEpisodePanel(controller: controller),
      ),
    );
  }

  Future<void> _openReviewStatus(BuildContext context) async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (context) => FractionallySizedBox(
        heightFactor: 0.92,
        child: ReviewStatusPanel(
          config: controller.config,
          secrets: controller.secrets,
        ),
      ),
    );
  }
}
