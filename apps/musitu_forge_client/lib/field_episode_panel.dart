import 'package:flutter/material.dart';

import 'domain/field_custody_contract.dart';
import 'network/field_episode_api.dart';
import 'runtime_app.dart' show ForgeRuntimeController;
import 'storage/encrypted_evidence_store.dart';

class FieldEpisodePanel extends StatefulWidget {
  const FieldEpisodePanel({super.key, required this.controller});

  final ForgeRuntimeController controller;

  @override
  State<FieldEpisodePanel> createState() => _FieldEpisodePanelState();
}

class _FieldEpisodePanelState extends State<FieldEpisodePanel> {
  final episodeId = TextEditingController();
  final priorRevision = TextEditingController(text: '0');
  final faultState = TextEditingController();
  final rootCause = TextEditingController();
  final repairActions = TextEditingController();
  final notes = TextEditingController();

  FieldEpisodeApi? api;
  List<_EpisodeEvidenceChoice> choices = const [];
  final Map<String, FieldDatasetAdmissionResult> admissions = {};
  FaultEpisodeSubmissionResult? result;
  String outcome = 'resolved';
  bool recurrenceObserved = false;
  bool loading = true;
  bool busy = false;
  String? error;

  @override
  void initState() {
    super.initState();
    episodeId.text = 'episode-${DateTime.now().toUtc().microsecondsSinceEpoch}';
    final config = widget.controller.config;
    if (config != null) {
      api = FieldEpisodeApi(
        config: config,
        secrets: widget.controller.secrets,
      );
    }
    Future<void>.microtask(_loadEvidence);
  }

  @override
  void dispose() {
    api?.close();
    episodeId.dispose();
    priorRevision.dispose();
    faultState.dispose();
    rootCause.dispose();
    repairActions.dispose();
    notes.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final assignment = controller.assignment;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Field episode'),
        actions: [
          IconButton(
            tooltip: 'Reload sealed evidence',
            onPressed: busy ? null : _loadEvidence,
            icon: const Icon(Icons.refresh),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(18),
        children: [
          Card(
            child: ListTile(
              leading: Icon(
                controller.hasCurrentOnlineAuthority
                    ? Icons.cloud_done_outlined
                    : Icons.lock_outline,
              ),
              title: Text(
                controller.hasCurrentOnlineAuthority
                    ? 'Current online authority verified'
                    : 'Online authority required for admission and ledger writes',
              ),
              subtitle: Text(
                assignment == null
                    ? 'No signed assignment is selected.'
                    : '${assignment.manufacturer} ${assignment.model} · ${assignment.siteId}\n'
                        'Local encrypted evidence is never deleted by this workflow.',
              ),
            ),
          ),
          const SizedBox(height: 12),
          const Card(
            child: Padding(
              padding: EdgeInsets.all(14),
              child: Text(
                'This workflow is evidence custody, not production authorization. '
                'Only SERVER_SEALED evidence can be admitted. Still images and server-derived video frames enter external_probe only; raw video is source custody only. '
                'No external expert credential, consensus, evaluation receipt, or superiority claim is created here.',
              ),
            ),
          ),
          if (loading || busy) ...[
            const SizedBox(height: 12),
            const LinearProgressIndicator(),
          ],
          if (error != null) ...[
            const SizedBox(height: 12),
            Text(error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
          ],
          const SizedBox(height: 18),
          Text(
            '1. Select sealed episode evidence',
            style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800),
          ),
          const SizedBox(height: 8),
          if (!loading && choices.isEmpty)
            const Card(
              child: Padding(
                padding: EdgeInsets.all(18),
                child: Text(
                  'No SERVER_SEALED evidence for the currently selected assignment is available on this device.',
                ),
              ),
            )
          else
            ...choices.map(_evidenceTile),
          const SizedBox(height: 12),
          FilledButton.icon(
            onPressed: busy || _selectedChoices.isEmpty ? null : _admitSelected,
            icon: const Icon(Icons.verified_outlined),
            label: const Text('Admit selected evidence to V9 external_probe'),
          ),
          const SizedBox(height: 22),
          Text(
            '2. Record diagnosis and repair outcome',
            style: Theme.of(context).textTheme.titleLarge?.copyWith(fontWeight: FontWeight.w800),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: episodeId,
            decoration: const InputDecoration(
              labelText: 'Episode ID',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: priorRevision,
            keyboardType: TextInputType.number,
            decoration: const InputDecoration(
              labelText: 'Expected prior revision',
              helperText: 'Use 0 for a new episode. Revisions are append-only.',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: faultState,
            minLines: 2,
            maxLines: 4,
            decoration: const InputDecoration(
              labelText: 'Observed fault state',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: rootCause,
            minLines: 2,
            maxLines: 4,
            decoration: const InputDecoration(
              labelText: 'Root cause',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: repairActions,
            minLines: 3,
            maxLines: 6,
            decoration: const InputDecoration(
              labelText: 'Repair actions',
              helperText: 'One action per line.',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 10),
          DropdownButtonFormField<String>(
            initialValue: outcome,
            decoration: const InputDecoration(
              labelText: 'Outcome',
              border: OutlineInputBorder(),
            ),
            items: const [
              DropdownMenuItem(value: 'resolved', child: Text('Resolved')),
              DropdownMenuItem(value: 'not_resolved', child: Text('Not resolved')),
              DropdownMenuItem(value: 'escalated', child: Text('Escalated')),
            ],
            onChanged: busy
                ? null
                : (value) => setState(() {
                      outcome = value ?? 'resolved';
                      if (outcome == 'resolved') recurrenceObserved = false;
                    }),
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            value: recurrenceObserved,
            onChanged: busy || outcome == 'resolved'
                ? null
                : (value) => setState(() => recurrenceObserved = value),
            title: const Text('Recurrence observed'),
            subtitle: const Text(
              'Resolved outcomes cannot be recorded with recurrence. Verification duration is derived by the server from V9 verification frames.',
            ),
          ),
          TextField(
            controller: notes,
            minLines: 2,
            maxLines: 5,
            decoration: const InputDecoration(
              labelText: 'Notes (optional)',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 12),
          FilledButton.icon(
            onPressed: busy || !_allSelectedAdmitted ? null : _submitEpisode,
            icon: const Icon(Icons.fact_check_outlined),
            label: const Text('Submit signed V9 fault episode'),
          ),
          if (result != null) ...[
            const SizedBox(height: 18),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Ledger result verified',
                      style: TextStyle(fontWeight: FontWeight.w800),
                    ),
                    const SizedBox(height: 6),
                    Text('Episode ${result!.episodeId} · revision ${result!.revision}'),
                    Text(
                      'Server-derived verification: ${result!.verificationSecondsDerived.toStringAsFixed(3)} seconds',
                    ),
                    SelectableText('Ground truth SHA-256  ${result!.groundTruthDigest}'),
                    SelectableText('Record hash  ${result!.recordHash}'),
                    const SizedBox(height: 6),
                    const Text(
                      'External expert consensus attached: NO · External evaluation receipt attached: NO',
                    ),
                  ],
                ),
              ),
            ),
          ],
          const SizedBox(height: 28),
        ],
      ),
    );
  }

  Widget _evidenceTile(_EpisodeEvidenceChoice choice) {
    final admission = admissions[choice.snapshot.evidenceId];
    return Card(
      margin: const EdgeInsets.only(bottom: 8),
      child: CheckboxListTile(
        value: choice.selected,
        onChanged: busy
            ? null
            : (value) => setState(() {
                  choice.selected = value ?? false;
                  result = null;
                }),
        title: Text('${choice.phase} · ${choice.view}'),
        subtitle: Text(
          '${choice.mediaKind} · ${choice.snapshot.evidenceId}\n'
          '${admission == null ? 'Not admitted' : 'Admitted: ${admission.assetIds.length} V9 asset(s)'}',
        ),
        secondary: Icon(
          admission == null ? Icons.lock_outline : Icons.verified_outlined,
        ),
        isThreeLine: true,
      ),
    );
  }

  List<_EpisodeEvidenceChoice> get _selectedChoices =>
      choices.where((item) => item.selected).toList(growable: false);

  bool get _allSelectedAdmitted =>
      _selectedChoices.isNotEmpty &&
      _selectedChoices.every((item) => admissions.containsKey(item.snapshot.evidenceId));

  Future<void> _loadEvidence() async {
    if (!mounted) return;
    setState(() {
      loading = true;
      error = null;
      result = null;
    });
    try {
      final assignment = widget.controller.assignment;
      if (assignment == null) {
        throw StateError('signed_assignment_required');
      }
      await widget.controller.refreshQueue(notify: false);
      final loaded = <_EpisodeEvidenceChoice>[];
      for (final snapshot in widget.controller.queue) {
        if (!snapshot.isCommitted) continue;
        final manifest = await widget.controller.store.readManifest(snapshot.evidenceId);
        final rawAssignment = manifest['assignment'];
        if (rawAssignment is! Map ||
            rawAssignment['assignment_id']?.toString() != assignment.assignmentId ||
            rawAssignment['technician_id']?.toString() != assignment.technicianId) {
          continue;
        }
        final phase = (manifest['phase'] ?? '').toString();
        final view = (manifest['view'] ?? '').toString();
        final mediaKind = (manifest['media_kind'] ?? '').toString();
        if (phase.isEmpty || view.isEmpty || !{'image', 'video'}.contains(mediaKind)) {
          continue;
        }
        loaded.add(
          _EpisodeEvidenceChoice(
            snapshot: snapshot,
            phase: phase,
            view: view,
            mediaKind: mediaKind,
          ),
        );
      }
      if (!mounted) return;
      setState(() {
        choices = loaded;
        admissions.removeWhere((key, _) => !loaded.any((item) => item.snapshot.evidenceId == key));
      });
    } catch (e) {
      if (mounted) setState(() => error = e.toString());
    } finally {
      if (mounted) setState(() => loading = false);
    }
  }

  Future<void> _requireCurrentAuthority() async {
    final current = widget.controller.assignment;
    if (current == null) throw StateError('signed_assignment_required');
    final refreshed = await widget.controller.refreshAuthorityStatus();
    if (!refreshed || !widget.controller.hasCurrentOnlineAuthority) {
      throw StateError(
        widget.controller.authorityRevoked
            ? 'verified_authority_revoked_write_blocked'
            : 'current_online_authority_required_for_field_write',
      );
    }
  }

  Future<void> _admitSelected() async {
    final client = api;
    if (client == null) {
      setState(() => error = widget.controller.configError ?? 'backend_transport_not_configured');
      return;
    }
    setState(() {
      busy = true;
      error = null;
      result = null;
    });
    try {
      await _requireCurrentAuthority();
      for (final choice in _selectedChoices) {
        final latest = await widget.controller.store.snapshot(choice.snapshot.evidenceId);
        if (latest == null || latest.state != EvidenceQueueState.serverSealed) {
          throw StateError('evidence_not_server_sealed:${choice.snapshot.evidenceId}');
        }
        final receipt = await widget.controller.store.readSignedReceipt(choice.snapshot.evidenceId);
        if (receipt == null) {
          throw StateError('signed_custody_receipt_required:${choice.snapshot.evidenceId}');
        }
        admissions[choice.snapshot.evidenceId] =
            await client.admitEvidence(choice.snapshot.evidenceId);
      }
      final missing = _missingMandatoryRequirements();
      if (missing.isNotEmpty) {
        error = 'V9 mandatory capture requirements still missing from the selected admitted set: ${missing.join(', ')}';
      }
    } catch (e) {
      error = e.toString();
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  List<String> _missingMandatoryRequirements() {
    final admittedChoices = _selectedChoices
        .where((item) => admissions.containsKey(item.snapshot.evidenceId))
        .toList(growable: false);
    final missing = <String>[];
    for (final requirement in ForgeFieldProtocol.requirements.where((item) => item.mandatory)) {
      final present = admittedChoices.any((choice) {
        final kindMatches = requirement.mediaKind == 'video_frame'
            ? choice.mediaKind == 'video'
            : choice.mediaKind == requirement.mediaKind;
        return choice.phase == requirement.phase &&
            choice.view == requirement.view &&
            kindMatches;
      });
      if (!present) missing.add(requirement.id);
    }
    return missing;
  }

  List<String> _assetsForPhase(String phase) {
    final values = <String>[];
    for (final choice in _selectedChoices.where((item) => item.phase == phase)) {
      final admitted = admissions[choice.snapshot.evidenceId];
      if (admitted != null) values.addAll(admitted.assetIds);
    }
    return values;
  }

  Future<void> _submitEpisode() async {
    final client = api;
    if (client == null) {
      setState(() => error = widget.controller.configError ?? 'backend_transport_not_configured');
      return;
    }
    setState(() {
      busy = true;
      error = null;
      result = null;
    });
    try {
      await _requireCurrentAuthority();
      final missing = _missingMandatoryRequirements();
      if (missing.isNotEmpty) {
        throw StateError('mandatory_v9_requirements_missing:${missing.join(',')}');
      }
      final actions = repairActions.text
          .split('\n')
          .map((value) => value.trim())
          .where((value) => value.isNotEmpty)
          .toList(growable: false);
      final request = FaultEpisodeSubmissionRequest(
        episodeId: episodeId.text.trim(),
        expectedPriorRevision: int.parse(priorRevision.text.trim()),
        healthyAssetIds: _assetsForPhase('healthy'),
        faultAssetIds: _assetsForPhase('fault'),
        interventionAssetIds: _assetsForPhase('intervention'),
        postRepairAssetIds: _assetsForPhase('post_repair'),
        verificationAssetIds: _assetsForPhase('verification'),
        faultState: faultState.text,
        rootCause: rootCause.text,
        repairActions: actions,
        outcome: outcome,
        recurrenceObserved: recurrenceObserved,
        notes: notes.text,
      );
      final recorded = await client.submitFaultEpisode(request);
      if (!mounted) return;
      setState(() {
        result = recorded;
        priorRevision.text = recorded.revision.toString();
      });
    } catch (e) {
      if (mounted) setState(() => error = e.toString());
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }
}

class _EpisodeEvidenceChoice {
  _EpisodeEvidenceChoice({
    required this.snapshot,
    required this.phase,
    required this.view,
    required this.mediaKind,
    this.selected = false,
  });

  final EvidenceQueueSnapshot snapshot;
  final String phase;
  final String view;
  final String mediaKind;
  bool selected;
}
