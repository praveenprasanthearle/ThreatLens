import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../models/investigation_model.dart';
import '../models/scan_result_model.dart';
import '../services/investigation_service.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/finding_card.dart';
import '../widgets/glass_card.dart';
import '../widgets/severity_badge.dart';

class ReportsScreen extends StatefulWidget {
  final String? initialInvestigationId;

  const ReportsScreen({super.key, this.initialInvestigationId});

  @override
  State<ReportsScreen> createState() => _ReportsScreenState();
}

class _ReportsScreenState extends State<ReportsScreen> {
  final InvestigationService _invService = InvestigationService();

  List<InvestigationModel> _cases = [];
  String? _selectedCaseId;
  IncidentReportModel? _report;
  bool _isLoadingCases = true;
  bool _isLoadingReport = false;
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _loadCases();
  }

  Future<void> _loadCases() async {
    setState(() => _isLoadingCases = true);
    try {
      final cases = await _invService.listInvestigations();
      setState(() {
        _cases = cases;
        _isLoadingCases = false;
        if (widget.initialInvestigationId != null) {
          _selectedCaseId = widget.initialInvestigationId;
        } else if (cases.isNotEmpty) {
          _selectedCaseId = cases.first.id;
        }
      });
      if (_selectedCaseId != null) {
        _fetchReport(_selectedCaseId!);
      }
    } catch (e) {
      setState(() {
        _isLoadingCases = false;
        _errorMessage = 'Failed to load cases: $e';
      });
    }
  }

  Future<void> _fetchReport(String caseId) async {
    setState(() {
      _isLoadingReport = true;
      _errorMessage = null;
    });

    try {
      final report = await _invService.getIncidentReport(caseId);
      setState(() {
        _report = report;
        _isLoadingReport = false;
      });
    } catch (e) {
      setState(() {
        _isLoadingReport = false;
        _errorMessage = 'Failed to generate incident report: $e';
      });
    }
  }

  void _exportJsonReport() {
    if (_report == null) return;
    final jsonString = const JsonEncoder.withIndent('  ').convert({
      'report_type': 'ThreatLens Forensic Incident Audit Report',
      'investigation_id': _report!.investigationId,
      'title': _report!.title,
      'generated_at': _report!.generatedAt.toIso8601String(),
      'investigator': _report!.investigator,
      'threat_score': _report!.threatScore,
      'severity': _report!.severity,
      'classification': _report!.classification,
      'attack_types': _report!.attackTypes,
      'summary': _report!.summary,
      'cryptographic_hashes': _report!.cryptographicHashes,
      'findings_count': _report!.findingsCount,
      'mitre_mappings': _report!.mitreMappings.map((m) => {
        'technique_id': m.techniqueId,
        'technique_name': m.techniqueName,
        'tactic': m.tactic,
        'description': m.description,
      }).toList(),
      'remediation_plan': _report!.remediationPlan.map((r) => {
        'priority': r.priority,
        'action': r.action,
        'target': r.target,
        'rationale': r.rationale,
      }).toList(),
    });

    Clipboard.setData(ClipboardData(text: jsonString));
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(
        content: Text('Cryptographic Incident Report JSON copied to clipboard!'),
        backgroundColor: ThreatLensColors.primaryGold,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Screen Header
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Forensic Incident Reports', style: ThreatLensTypography.displayMedium),
                  const SizedBox(height: 4),
                  Text('Cryptographic Chain of Custody & Executive Incident Audit Generator', style: ThreatLensTypography.bodySmall),
                ],
              ),
              if (_report != null)
                ElevatedButton.icon(
                  onPressed: _exportJsonReport,
                  icon: const Icon(Icons.copy_all_rounded, size: 16),
                  label: const Text('EXPORT REPORT JSON'),
                ),
            ],
          ),
          const SizedBox(height: 20),

          // Case Selector
          GlassCard(
            child: Row(
              children: [
                const Icon(Icons.folder_open_rounded, color: ThreatLensColors.primaryGold, size: 20),
                const SizedBox(width: 12),
                Text('SELECT CASE', style: ThreatLensTypography.sectionHeader),
                const SizedBox(width: 14),
                Expanded(
                  child: _isLoadingCases
                      ? const LinearProgressIndicator(color: ThreatLensColors.primaryGold)
                      : (_cases.isEmpty
                          ? Text('No investigations found. Create a case first.', style: ThreatLensTypography.bodySmall)
                          : DropdownButtonHideUnderline(
                              child: DropdownButton<String>(
                                value: _selectedCaseId,
                                dropdownColor: ThreatLensColors.surfaceElevated,
                                isExpanded: true,
                                items: _cases.map((c) {
                                  return DropdownMenuItem(
                                    value: c.id,
                                    child: Text(
                                      '${c.id} • ${c.title} (${c.classification})',
                                      style: ThreatLensTypography.monoSmall.copyWith(fontSize: 12),
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                  );
                                }).toList(),
                                onChanged: (val) {
                                  if (val != null) {
                                    setState(() => _selectedCaseId = val);
                                    _fetchReport(val);
                                  }
                                },
                              ),
                            )),
                ),
                IconButton(
                  icon: const Icon(Icons.refresh_rounded, size: 18, color: ThreatLensColors.textMuted),
                  onPressed: _loadCases,
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),

          if (_isLoadingReport) ...[
            const Center(
              child: Padding(
                padding: EdgeInsets.all(40),
                child: CircularProgressIndicator(color: ThreatLensColors.primaryGold),
              ),
            ),
          ] else if (_errorMessage != null) ...[
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: ThreatLensColors.severityCriticalBg,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: ThreatLensColors.severityCriticalBorder),
              ),
              child: Text(_errorMessage!, style: ThreatLensTypography.bodySmall.copyWith(color: ThreatLensColors.severityCritical)),
            ),
          ] else if (_report == null) ...[
            // Empty State Card
            GlassCard(
              padding: const EdgeInsets.symmetric(vertical: 40, horizontal: 24),
              child: Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Container(
                      width: 64,
                      height: 64,
                      decoration: BoxDecoration(
                        color: ThreatLensColors.primaryGold.withValues(alpha: 0.12),
                        borderRadius: BorderRadius.circular(16),
                        border: Border.all(color: ThreatLensColors.primaryGold.withValues(alpha: 0.3)),
                      ),
                      child: const Icon(
                        Icons.description_outlined,
                        size: 32,
                        color: ThreatLensColors.primaryGold,
                      ),
                    ),
                    const SizedBox(height: 16),
                    Text(
                      _cases.isEmpty
                          ? 'No Forensic Cases Available for Reporting'
                          : 'Select an Investigation Case',
                      style: ThreatLensTypography.titleLarge.copyWith(
                        color: ThreatLensColors.deepNavy,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 8),
                    ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 480),
                      child: Text(
                        _cases.isEmpty
                            ? 'Create an investigation case and ingest evidence to automatically certify cryptographic chain-of-custody reports, MITRE ATT&CK® mappings, and remediation playbooks.'
                            : 'Choose an investigation case from the selector above to compile and view its cryptographic forensic audit dossier.',
                        style: ThreatLensTypography.bodySmall.copyWith(height: 1.5),
                        textAlign: TextAlign.center,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ] else if (_report != null) ...[
            // Report Header
            GlassCard(
              borderColor: ThreatLensColors.primaryGold.withValues(alpha: 0.4),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      Row(
                        children: [
                          Container(
                            padding: const EdgeInsets.all(6),
                            decoration: BoxDecoration(
                              color: ThreatLensColors.severitySafe.withValues(alpha: 0.12),
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: ThreatLensColors.severitySafe.withValues(alpha: 0.4)),
                            ),
                            child: const Icon(Icons.verified_user_rounded, color: ThreatLensColors.severitySafe, size: 16),
                          ),
                          const SizedBox(width: 8),
                          Text(
                            'CRYPTOGRAPHIC FORENSIC AUDIT SEAL',
                            style: ThreatLensTypography.sectionHeader.copyWith(
                              color: ThreatLensColors.severitySafe,
                              fontSize: 10.5,
                            ),
                          ),
                        ],
                      ),
                      Text(
                        'CASE REF: ${_report!.investigationId}',
                        style: ThreatLensTypography.monoSmall.copyWith(color: ThreatLensColors.primaryGold, fontWeight: FontWeight.bold),
                      ),
                    ],
                  ),
                  const SizedBox(height: 14),
                  Text(_report!.title, style: ThreatLensTypography.titleLarge),
                  const SizedBox(height: 6),
                  Text(
                    'Investigator: ${_report!.investigator} • Generated: ${_report!.generatedAt.toLocal().toString().split(".")[0]}',
                    style: ThreatLensTypography.bodySmall,
                  ),
                  const SizedBox(height: 16),
                  Row(
                    children: [
                      SeverityBadge(severity: _report!.severity),
                      const SizedBox(width: 10),
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                        decoration: BoxDecoration(
                          color: ThreatLensColors.primaryGold.withValues(alpha: 0.15),
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: ThreatLensColors.primaryGold.withValues(alpha: 0.4)),
                        ),
                        child: Text(
                          _report!.classification,
                          style: ThreatLensTypography.monoSmall.copyWith(color: ThreatLensColors.primaryGold, fontWeight: FontWeight.bold, fontSize: 11),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 14),
                  Text(_report!.summary, style: ThreatLensTypography.bodyMedium),
                ],
              ),
            ),
            const SizedBox(height: 20),

            // Cryptographic Hashes Chain of Custody
            Text('EVIDENCE CRYPTOGRAPHIC INTEGRITY CHAIN', style: ThreatLensTypography.sectionHeader),
            const SizedBox(height: 10),
            GlassCard(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('SHA-256 ARTIFACT DIGESTS (${_report!.cryptographicHashes.length})', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.cyberCyan, fontWeight: FontWeight.bold)),
                  const SizedBox(height: 10),
                  ListView.separated(
                    shrinkWrap: true,
                    physics: const NeverScrollableScrollPhysics(),
                    itemCount: _report!.cryptographicHashes.length,
                    separatorBuilder: (_, _) => const Divider(height: 14),
                    itemBuilder: (context, idx) {
                      final item = _report!.cryptographicHashes[idx];
                      return Row(
                        children: [
                          Icon(Icons.lock_outline_rounded, color: ThreatLensColors.cyberCyan, size: 16),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text('${item["evidence_id"]} • ${item["filename"]} (${item["evidence_type"]})', style: ThreatLensTypography.titleMedium.copyWith(fontSize: 12)),
                                const SizedBox(height: 2),
                                SelectableText(
                                  'SHA-256: ${item["sha256"]}',
                                  style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.textMuted),
                                ),
                              ],
                            ),
                          ),
                        ],
                      );
                    },
                  ),
                ],
              ),
            ),
            const SizedBox(height: 20),

            // MITRE ATT&CK Matrix
            Text('MITRE ATT&CK® ENTERPRISE MAPPINGS', style: ThreatLensTypography.sectionHeader),
            const SizedBox(height: 10),
            if (_report!.mitreMappings.isEmpty) ...[
              GlassCard(child: Text('No MITRE ATT&CK threat tactics mapped for this benign incident.', style: ThreatLensTypography.bodySmall)),
            ] else ...[
              ListView.separated(
                shrinkWrap: true,
                physics: const NeverScrollableScrollPhysics(),
                itemCount: _report!.mitreMappings.length,
                separatorBuilder: (_, _) => const SizedBox(height: 10),
                itemBuilder: (context, idx) {
                  final m = _report!.mitreMappings[idx];
                  return GlassCard(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                              decoration: BoxDecoration(
                                color: ThreatLensColors.cyberCyan.withValues(alpha: 0.15),
                                borderRadius: BorderRadius.circular(4),
                                border: Border.all(color: ThreatLensColors.cyberCyan.withValues(alpha: 0.4)),
                              ),
                              child: Text(m.techniqueId, style: ThreatLensTypography.monoSmall.copyWith(color: ThreatLensColors.cyberCyan, fontWeight: FontWeight.bold)),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Text(m.techniqueName, style: ThreatLensTypography.titleMedium.copyWith(fontSize: 13, fontWeight: FontWeight.w600)),
                            ),
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                              decoration: BoxDecoration(color: ThreatLensColors.surfaceCanvas, borderRadius: BorderRadius.circular(4)),
                              child: Text(m.tactic, style: ThreatLensTypography.monoSmall.copyWith(fontSize: 9, color: ThreatLensColors.textMuted)),
                            ),
                          ],
                        ),
                        const SizedBox(height: 6),
                        Text(m.description, style: ThreatLensTypography.bodySmall),
                      ],
                    ),
                  );
                },
              ),
            ],
            const SizedBox(height: 20),

            // Remediation Recommendations Plan
            Text('INCIDENT REMEDIATION & MITIGATION ACTIONS', style: ThreatLensTypography.sectionHeader),
            const SizedBox(height: 10),
            ListView.separated(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              itemCount: _report!.remediationPlan.length,
              separatorBuilder: (_, _) => const SizedBox(height: 10),
              itemBuilder: (context, idx) {
                final r = _report!.remediationPlan[idx];
                final isUrgent = r.priority == 'URGENT';
                final isHigh = r.priority == 'HIGH';
                return GlassCard(
                  borderColor: isUrgent ? ThreatLensColors.severityCriticalBorder : (isHigh ? ThreatLensColors.severityHighBorder : null),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Row(
                            children: [
                              Icon(
                                isUrgent ? Icons.crisis_alert_rounded : Icons.shield_outlined,
                                color: isUrgent ? ThreatLensColors.severityCritical : ThreatLensColors.primaryGold,
                                size: 18,
                              ),
                              const SizedBox(width: 8),
                              Text(r.action, style: ThreatLensTypography.titleMedium.copyWith(fontSize: 13, fontWeight: FontWeight.w700)),
                            ],
                          ),
                          SeverityBadge(severity: r.priority, isCompact: true),
                        ],
                      ),
                      const SizedBox(height: 6),
                      Text('Target System: ${r.target}', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.cyberCyan)),
                      const SizedBox(height: 4),
                      Text('Rationale: ${r.rationale}', style: ThreatLensTypography.bodySmall),
                    ],
                  ),
                );
              },
            ),
            const SizedBox(height: 20),

            // Discovered Findings
            Text('CASE FINDINGS MATRIX (${_report!.findings.length})', style: ThreatLensTypography.sectionHeader),
            const SizedBox(height: 10),
            ListView.separated(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              itemCount: _report!.findings.length,
              separatorBuilder: (_, _) => const SizedBox(height: 10),
              itemBuilder: (context, idx) {
                final f = _report!.findings[idx];
                return FindingCard(
                  title: f.type.replaceAll('_', ' '),
                  severity: f.severity,
                  confidence: f.confidence,
                  explanation: f.explanation,
                  evidence: f.evidence,
                  source: f.source,
                  relatedIndicators: f.relatedIndicators,
                );
              },
            ),
          ],
        ],
      ),
    );
  }
}
