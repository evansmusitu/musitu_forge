import 'package:flutter/material.dart';

import 'network/custody_api.dart';
import 'network/review_status_api.dart';
import 'security/device_secrets.dart';

class ReviewStatusPanel extends StatefulWidget {
  const ReviewStatusPanel({
    super.key,
    required this.config,
    required this.secrets,
  });

  final ForgeApiConfig? config;
  final DeviceSecrets secrets;

  @override
  State<ReviewStatusPanel> createState() => _ReviewStatusPanelState();
}

class _ReviewStatusPanelState extends State<ReviewStatusPanel> {
  final TextEditingController episodeId = TextEditingController();
  ReviewStatusApi? _api;
  VerifiedReviewAuthorityStatus? _status;
  String? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    final config = widget.config;
    if (config != null) {
      _api = ReviewStatusApi(config: config, secrets: widget.secrets);
    }
  }

  @override
  void dispose() {
    episodeId.dispose();
    _api?.close();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final status = _status;
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text(
          'Expert review custody',
          style: Theme.of(context).textTheme.headlineMedium?.copyWith(
                fontWeight: FontWeight.w800,
              ),
        ),
        const SizedBox(height: 8),
        const Text(
          'Read-only projection of signed V9 review-custody state. This surface cannot create experts, credentials, reviews, consensus, or field-evaluation receipts.',
        ),
        const SizedBox(height: 16),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                TextField(
                  controller: episodeId,
                  enabled: _api != null && !_busy,
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: const InputDecoration(
                    labelText: 'Episode ID (optional)',
                    helperText: 'Leave blank for global credential/review custody status.',
                    border: OutlineInputBorder(),
                  ),
                ),
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: _api == null || _busy ? null : _refresh,
                  icon: const Icon(Icons.verified_outlined),
                  label: const Text('Verify signed review status'),
                ),
                if (_busy) ...[
                  const SizedBox(height: 12),
                  const LinearProgressIndicator(),
                ],
              ],
            ),
          ),
        ),
        if (_api == null) ...[
          const SizedBox(height: 12),
          const Card(
            child: ListTile(
              leading: Icon(Icons.lock_outline),
              title: Text('Review-status transport disabled'),
              subtitle: Text(
                'The normal FORGE backend trust configuration is unavailable, so no review authority is inferred.',
              ),
            ),
          ),
        ],
        if (_error != null) ...[
          const SizedBox(height: 12),
          Card(
            child: ListTile(
              leading: Icon(
                Icons.gpp_bad_outlined,
                color: Theme.of(context).colorScheme.error,
              ),
              title: const Text('Signed review status unavailable'),
              subtitle: SelectableText(_error!),
            ),
          ),
        ],
        if (status != null) ...[
          const SizedBox(height: 16),
          _summaryCard(context, status),
          const SizedBox(height: 12),
          _custodyCard(context, status),
          if (status.episodeId.isNotEmpty) ...[
            const SizedBox(height: 12),
            _episodeCard(context, status),
          ],
          const SizedBox(height: 12),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Claim boundary',
                    style: TextStyle(fontWeight: FontWeight.w800),
                  ),
                  const SizedBox(height: 8),
                  const Text(
                    'Credential-record counts and custody validity are structural evidence only. They do not by themselves establish real external expert identity, independence, qualification, or field-evidence completeness.',
                  ),
                  const SizedBox(height: 8),
                  SelectableText(
                    'Status SHA-256  ${status.statusSha256}',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                  SelectableText(
                    'Checked at  ${status.checkedAt.toIso8601String()}',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ],
              ),
            ),
          ),
        ],
      ],
    );
  }

  Widget _summaryCard(
    BuildContext context,
    VerifiedReviewAuthorityStatus status,
  ) {
    final configured = status.configured;
    return Card(
      child: ListTile(
        leading: Icon(
          configured ? Icons.fact_check_outlined : Icons.info_outline,
        ),
        title: Text(
          configured
              ? 'Review authority configured'
              : 'Review authority not configured',
        ),
        subtitle: Text(
          configured
              ? 'The response is signed and protocol-bound. Review and credential custody are evaluated independently below.'
              : 'The signed server response explicitly reports no configured expert-review authority. No expert status is inferred.',
        ),
      ),
    );
  }

  Widget _custodyCard(
    BuildContext context,
    VerifiedReviewAuthorityStatus status,
  ) {
    final healthy = status.custodyHealthy;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  healthy
                      ? Icons.verified_user_outlined
                      : Icons.shield_outlined,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    healthy
                        ? 'Custody structures valid'
                        : 'Custody structures not fully valid/configured',
                    style: const TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(
              'Active credential records: ${status.activeCredentialRecordCount}',
            ),
            Text(
              'Credential custody problems: ${status.credentialCustodyProblemCount}',
            ),
            Text(
              'Review custody problems: ${status.reviewCustodyProblemCount}',
            ),
            if (status.activeCredentialDigest.isNotEmpty)
              SelectableText(
                'Active credential digest  ${status.activeCredentialDigest}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
          ],
        ),
      ),
    );
  }

  Widget _episodeCard(
    BuildContext context,
    VerifiedReviewAuthorityStatus status,
  ) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  status.episodeConsensusAccepted
                      ? Icons.groups_outlined
                      : Icons.rule_outlined,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    status.episodeConsensusAccepted
                        ? 'Episode consensus accepted by custody rules'
                        : 'Episode consensus not accepted',
                    style: const TextStyle(fontWeight: FontWeight.w800),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            SelectableText('Episode  ${status.episodeId}'),
            Text('Reviewer records: ${status.episodeReviewerCount}'),
            Text('Organizations: ${status.episodeOrganizationCount}'),
            Text('Reason: ${status.episodeConsensusReason}'),
            if (status.episodeConsensusReference.isNotEmpty)
              SelectableText(
                'Consensus reference  ${status.episodeConsensusReference}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            if (status.episodeConsensusSemanticDigest.isNotEmpty)
              SelectableText(
                'Semantic digest  ${status.episodeConsensusSemanticDigest}',
                style: Theme.of(context).textTheme.bodySmall,
              ),
          ],
        ),
      ),
    );
  }

  Future<void> _refresh() async {
    final api = _api;
    if (api == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final status = await api.fetch(episodeId: episodeId.text);
      if (!mounted) return;
      setState(() {
        _status = status;
        _error = null;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _status = null;
        _error = error.toString();
      });
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }
}
