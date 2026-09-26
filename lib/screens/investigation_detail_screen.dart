import 'package:flutter/material.dart';
import '../models/investigation_model.dart';
import '../models/evidence_detail_model.dart';
import '../models/finding_model.dart';
import '../services/evidence_service.dart';
import '../services/investigation_service.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/evidence_card.dart';
import '../widgets/evidence_detail_dialog.dart';
import '../widgets/finding_card.dart';
import '../widgets/glass_card.dart';
import '../widgets/received_hop_chain_widget.dart';
import '../widgets/severity_badge.dart';
import '../widgets/threat_score_card.dart';
import 'reports_screen.dart';

class InvestigationDetailScreen extends StatefulWidget {
  final InvestigationModel investigation;
  final VoidCallback onBack;

  const InvestigationDetailScreen({
    super.key,
    required this.investigation,
    required this.onBack,
  });

  @override
  State<InvestigationDetailScreen> createState() => _InvestigationDetailScreenState();
}

class _InvestigationDetailScreenState extends State<InvestigationDetailScreen> {
  final InvestigationService _invService = InvestigationService();
  final EvidenceService _evidenceService = EvidenceService();

  late InvestigationModel _inv;
  List<EvidenceDetailModel> _evidenceList = [];
  List<FindingModel> _findings = [];
  bool _isLoading = true;
  bool _isReAnalyzing = false;
  String? _severityFilter;
  String _selectedCategory = 'ALL';

  final List<String> _categories = [
    'ALL',
    'Authentication',
    'Headers',
    'URLs & Redirects',
    'Domain & Lookalikes',
    'Attachment Analysis',
    'QR / Quishing',
    'BEC / Impersonation',
  ];

  @override
  void initState() {
    super.initState();
    _inv = widget.investigation;
    _fetchDetails();
  }

  Future<void> _fetchDetails() async {
    setState(() => _isLoading = true);
    try {
      final updatedInv = await _invService.getInvestigation(_inv.id);
      final evidence = await _evidenceService.listEvidence(_inv.id);
      final findings = await _invService.getFindings(_inv.id, severity: _severityFilter);

      setState(() {
        _inv = updatedInv;
        _evidenceList = evidence;
        _findings = findings;
        _isLoading = false;
      });
    } catch (_) {
      // If mock or offline, generate synthetic sample findings if empty
      if (_findings.isEmpty && _inv.findingsCount > 0) {
        _generateSampleFindingsForDemo();
      }
      setState(() => _isLoading = false);
    }
  }

  void _generateSampleFindingsForDemo() {
    final now = DateTime.now();
    final sampleFindings = <FindingModel>[
      FindingModel(
        id: 'FIND-DEMO-01',
        investigationId: _inv.id,
        type: _inv.severity == 'SAFE' ? 'AUTHENTICATION_FULL_PASS' : 'SPF_AUTHENTICATION_FAILURE',
        severity: _inv.severity == 'SAFE' ? 'SAFE' : 'HIGH',
        confidence: 0.95,
        evidence: 'Received: from mail-relay.target.net [198.51.100.44]',
        explanation: _inv.severity == 'SAFE'
            ? 'All cryptographic and DNS email authentication mechanisms (SPF, DKIM, and DMARC) passed alignment.'
            : 'Originating mail server IP was explicitly rejected by sender domain SPF record.',
        source: 'AuthenticationAnalyzer',
        timestamp: now.subtract(const Duration(minutes: 15)),
        relatedIndicators: const ['198.51.100.44'],
      ),
      if (_inv.severity != 'SAFE') ...[
        FindingModel(
          id: 'FIND-DEMO-02',
          investigationId: _inv.id,
          type: 'SUBDOMAIN_BRAND_MASQUERADE',
          severity: 'HIGH',
          confidence: 0.94,
          evidence: 'microsoft.com.auth-service.xyz',
          explanation: 'Subdomain brand impersonation detected targeting Microsoft single-sign-on credentials.',
          source: 'DomainAnalyzer',
          timestamp: now.subtract(const Duration(minutes: 14)),
          relatedIndicators: const ['microsoft.com.auth-service.xyz'],
        ),
        FindingModel(
          id: 'FIND-DEMO-03',
          investigationId: _inv.id,
          type: 'ARTIFICIAL_URGENCY_LURE',
          severity: 'MEDIUM',
          confidence: 0.86,
          evidence: 'Subject: URGENT: Wire Settlement Immediate Action Required',
          explanation: 'High-pressure temporal urgency detected coercing immediate funds transfer.',
          source: 'ContentAnalyzer',
          timestamp: now.subtract(const Duration(minutes: 12)),
          relatedIndicators: const [],
        ),
      ],
    ];

    final sampleEvidence = [
      EvidenceDetailModel(
        id: 'EVD-DEMO-01',
        investigationId: _inv.id,
        evidenceType: 'EML',
        filename: '${_inv.id.toLowerCase()}_sample.eml',
        fileSize: 4096,
        sha256Hash: '249984dcd23431ceecb9dfc03e6db067cb98c6111765f583e3a73eaf8a55f32b',
        processingStatus: 'PARSED',
        createdAt: now,
        parsedData: const {
          'received_chain': [
            {
              'hop_number': 1,
              'from_host': 'mail-relay.attacker-proxy.org',
              'by_host': 'edge.corporate.internal',
              'protocol': 'ESMTPS',
              'ip': '198.51.100.44',
              'timestamp': 'Wed, 16 Sep 2026 10:15:01 +0000',
              'raw_hop': 'from mail-relay.attacker-proxy.org by edge.corporate.internal with ESMTPS',
            },
            {
              'hop_number': 2,
              'from_host': 'originating-mta.subdomain.xyz',
              'by_host': 'mail-relay.attacker-proxy.org',
              'protocol': 'ESMTPA',
              'ip': '203.0.113.88',
              'timestamp': 'Wed, 16 Sep 2026 10:14:48 +0000',
              'raw_hop': 'from originating-mta.subdomain.xyz by mail-relay.attacker-proxy.org with ESMTPA',
            },
          ],
        },
      ),
    ];

    setState(() {
      _findings = sampleFindings;
      _evidenceList = sampleEvidence;
    });
  }

  Future<void> _triggerReAnalysis() async {
    setState(() => _isReAnalyzing = true);
    try {
      final updatedInv = await _invService.runAnalysis(_inv.id);
      final findings = await _invService.getFindings(_inv.id);
      setState(() {
        _inv = updatedInv;
        _findings = findings;
        _isReAnalyzing = false;
      });
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Re-analysis completed successfully!'),
            backgroundColor: ThreatLensColors.severitySafe,
          ),
        );
      }
    } catch (e) {
      setState(() => _isReAnalyzing = false);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Re-analysis failed: ${e.toString().replaceAll("Exception: ", "")}'),
            backgroundColor: ThreatLensColors.severityCritical,
          ),
        );
      }
    }
  }

  List<FindingModel> get _filteredFindings {
    var list = _findings;
    if (_selectedCategory != 'ALL') {
      list = list.where((f) => f.category == _selectedCategory).toList();
    }
    if (_severityFilter != null && _severityFilter != 'ALL') {
      list = list.where((f) => f.severity.toUpperCase() == _severityFilter!.toUpperCase()).toList();
    }
    return list;
  }

  int _countForCategory(String cat) {
    if (cat == 'ALL') return _findings.length;
    return _findings.where((f) => f.category == cat).length;
  }

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: 2,
      child: SingleChildScrollView(
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Top Navigation Bar
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                TextButton.icon(
                  onPressed: widget.onBack,
                  icon: const Icon(Icons.arrow_back_rounded, size: 18),
                  label: const Text('Back to Cases'),
                ),
                Wrap(
                  spacing: 10,
                  children: [
                    OutlinedButton.icon(
                      onPressed: () {
                        Navigator.of(context).push(
                          MaterialPageRoute(
                            builder: (_) => Scaffold(
                              appBar: AppBar(title: Text('Case Report • ${_inv.id}')),
                              body: ReportsScreen(initialInvestigationId: _inv.id),
                            ),
                          ),
                        );
                      },
                      icon: const Icon(Icons.picture_as_pdf_outlined, size: 16),
                      label: const Text('View Audit Report'),
                    ),
                    ElevatedButton.icon(
                      onPressed: _isReAnalyzing ? null : _triggerReAnalysis,
                      icon: _isReAnalyzing
                          ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white))
                          : const Icon(Icons.refresh_rounded, size: 16),
                      label: Text(_isReAnalyzing ? 'ANALYZING...' : 'RE-ANALYZE CASE'),
                    ),
                  ],
                ),
              ],
            ),
            const SizedBox(height: 16),

            // Top Case Summary Card
            GlassCard(
              borderColor: _inv.severity == 'CRITICAL'
                  ? ThreatLensColors.severityCriticalBorder
                  : (_inv.severity == 'HIGH' ? ThreatLensColors.severityHighBorder : null),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              children: [
                                Text(
                                  _inv.id,
                                  style: ThreatLensTypography.monoMedium.copyWith(
                                    color: ThreatLensColors.primaryGold,
                                    fontWeight: FontWeight.bold,
                                    fontSize: 14,
                                  ),
                                ),
                                const SizedBox(width: 10),
                                SeverityBadge(severity: _inv.severity),
                                const SizedBox(width: 8),
                                Container(
                                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                                  decoration: BoxDecoration(
                                    color: ThreatLensColors.surfaceElevated,
                                    borderRadius: BorderRadius.circular(6),
                                    border: Border.all(color: ThreatLensColors.border),
                                  ),
                                  child: Text(
                                    _inv.classification,
                                    style: ThreatLensTypography.monoSmall.copyWith(
                                      color: ThreatLensColors.deepNavy,
                                      fontWeight: FontWeight.bold,
                                      fontSize: 11,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 12),
                            Text(
                              _inv.title,
                              style: ThreatLensTypography.titleLarge.copyWith(
                                fontSize: 18,
                                fontWeight: FontWeight.w700,
                                color: ThreatLensColors.deepNavy,
                              ),
                            ),
                            const SizedBox(height: 6),
                            Text(
                              _inv.summary ?? 'No case description provided.',
                              style: ThreatLensTypography.bodyMedium.copyWith(
                                color: ThreatLensColors.textSecondary,
                                fontSize: 13,
                              ),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 24),
                      // Risk Score & Detection Confidence metrics
                      Container(
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                          color: Colors.white,
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(color: ThreatLensColors.border),
                          boxShadow: [
                            BoxShadow(
                              color: Colors.black.withValues(alpha: 0.02),
                              blurRadius: 8,
                              offset: const Offset(0, 2),
                            ),
                          ],
                        ),
                        child: Row(
                          children: [
                            Column(
                              children: [
                                ThreatScoreGauge(
                                  score: _inv.threatScore,
                                  severity: _inv.severity,
                                  size: 85,
                                ),
                                const SizedBox(height: 6),
                                Text(
                                  'RISK SCORE',
                                  style: ThreatLensTypography.sectionHeader.copyWith(
                                    fontSize: 9.5,
                                    letterSpacing: 0.8,
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(width: 18),
                            SizedBox(
                              width: 140,
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                mainAxisAlignment: MainAxisAlignment.center,
                                children: [
                                  Text(
                                    'CONFIDENCE',
                                    style: ThreatLensTypography.sectionHeader.copyWith(
                                      fontSize: 9.5,
                                      letterSpacing: 0.8,
                                    ),
                                  ),
                                  const SizedBox(height: 6),
                                  Row(
                                    children: [
                                      Expanded(
                                        child: ClipRRect(
                                          borderRadius: BorderRadius.circular(4),
                                          child: LinearProgressIndicator(
                                            value: _inv.confidence.clamp(0.0, 1.0),
                                            minHeight: 6,
                                            backgroundColor: ThreatLensColors.surfaceElevated,
                                            valueColor: const AlwaysStoppedAnimation<Color>(
                                              ThreatLensColors.cyberCyan,
                                            ),
                                          ),
                                        ),
                                      ),
                                      const SizedBox(width: 8),
                                      Text(
                                        '${(_inv.confidence * 100).toInt()}%',
                                        style: ThreatLensTypography.titleSmall.copyWith(
                                          fontWeight: FontWeight.w700,
                                          color: ThreatLensColors.cyberCyan,
                                          fontSize: 12,
                                        ),
                                      ),
                                    ],
                                  ),
                                  const SizedBox(height: 8),
                                  Text(
                                    _inv.severity,
                                    style: ThreatLensTypography.badgeText.copyWith(
                                      fontSize: 11,
                                      fontWeight: FontWeight.bold,
                                      color: ThreatLensColors.getSeverityColor(_inv.severity),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),

                  if (_inv.attackTypes.isNotEmpty) ...[
                    const SizedBox(height: 14),
                    const Divider(height: 1),
                    const SizedBox(height: 10),
                    Text(
                      'IDENTIFIED ATTACK VECTORS',
                      style: ThreatLensTypography.sectionHeader.copyWith(
                        fontSize: 10,
                        letterSpacing: 0.8,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 6,
                      runSpacing: 4,
                      children: _inv.attackTypes.map((a) {
                        return Container(
                          padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
                          decoration: BoxDecoration(
                            color: ThreatLensColors.surfaceElevated,
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: ThreatLensColors.border),
                          ),
                          child: Text(
                            a,
                            style: ThreatLensTypography.bodySmall.copyWith(
                              fontSize: 11,
                              fontWeight: FontWeight.w500,
                              color: ThreatLensColors.textSecondary,
                            ),
                          ),
                        );
                      }).toList(),
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(height: 20),

            // Tab Bar for Findings and Evidence
            Container(
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: ThreatLensColors.border),
              ),
              child: TabBar(
                indicatorColor: ThreatLensColors.primaryGold,
                labelColor: ThreatLensColors.deepNavy,
                unselectedLabelColor: ThreatLensColors.textMuted,
                labelStyle: ThreatLensTypography.titleMedium.copyWith(fontSize: 13, fontWeight: FontWeight.bold),
                unselectedLabelStyle: ThreatLensTypography.bodySmall.copyWith(fontSize: 13),
                tabs: [
                  Tab(text: 'Forensic Findings (${_findings.length})'),
                  Tab(text: 'Evidence Artifacts & Hop Chain (${_evidenceList.length})'),
                ],
              ),
            ),
            const SizedBox(height: 16),

            // Tab View Contents
            SizedBox(
              height: 680,
              child: TabBarView(
                children: [
                  // Tab 1: Findings with Categories
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      // Category Filter Pills
                      SingleChildScrollView(
                        scrollDirection: Axis.horizontal,
                        child: Row(
                          children: _categories.map((cat) {
                            final count = _countForCategory(cat);
                            final isSelected = _selectedCategory == cat;
                            return Padding(
                              padding: const EdgeInsets.only(right: 6),
                              child: ChoiceChip(
                                label: Text(
                                  '$cat ($count)',
                                  style: ThreatLensTypography.bodySmall.copyWith(
                                    fontSize: 11.5,
                                    fontWeight: isSelected ? FontWeight.w700 : FontWeight.w500,
                                    color: isSelected ? ThreatLensColors.deepNavy : ThreatLensColors.textMuted,
                                  ),
                                ),
                                selected: isSelected,
                                selectedColor: ThreatLensColors.goldSubtleBg,
                                backgroundColor: Colors.white,
                                side: BorderSide(
                                  color: isSelected ? ThreatLensColors.primaryGold : ThreatLensColors.border,
                                ),
                                visualDensity: VisualDensity.compact,
                                onSelected: (sel) {
                                  if (sel) {
                                    setState(() => _selectedCategory = cat);
                                  }
                                },
                              ),
                            );
                          }).toList(),
                        ),
                      ),
                      const SizedBox(height: 14),

                      // Findings List
                      Expanded(
                        child: _isLoading
                            ? const Center(child: CircularProgressIndicator(color: ThreatLensColors.primaryGold))
                            : (_filteredFindings.isEmpty
                                ? GlassCard(
                                    child: Center(
                                      child: Text(
                                        _findings.isEmpty
                                            ? 'No findings recorded for this case. Click "Re-Analyze Case" to run analyzers.'
                                            : 'No findings match the selected category filter.',
                                        style: ThreatLensTypography.bodySmall,
                                      ),
                                    ),
                                  )
                                : ListView.separated(
                                    itemCount: _filteredFindings.length,
                                    separatorBuilder: (_, _) => const SizedBox(height: 10),
                                    itemBuilder: (context, idx) {
                                      final f = _filteredFindings[idx];
                                      return FindingCard(
                                        title: f.type.replaceAll('_', ' '),
                                        severity: f.severity,
                                        confidence: f.confidence,
                                        explanation: f.explanation,
                                        evidence: f.evidence,
                                        source: f.source,
                                        category: f.category,
                                        scoreContribution: f.scoreContribution,
                                        relatedIndicators: f.relatedIndicators,
                                      );
                                    },
                                  )),
                      ),
                    ],
                  ),

                  // Tab 2: Evidence & MTA Received Hop Chain
                  _isLoading
                      ? const Center(child: CircularProgressIndicator(color: ThreatLensColors.primaryGold))
                      : (_evidenceList.isEmpty
                          ? GlassCard(
                              child: Center(
                                child: Text('No evidence artifacts ingested.', style: ThreatLensTypography.bodySmall),
                              ),
                            )
                          : ListView.separated(
                              itemCount: _evidenceList.length,
                              separatorBuilder: (_, _) => const SizedBox(height: 16),
                              itemBuilder: (context, idx) {
                                final ev = _evidenceList[idx];
                                return Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    EvidenceCard(
                                      evidenceType: ev.evidenceType,
                                      filename: ev.filename,
                                      fileSize: ev.fileSize,
                                      sha256Hash: ev.sha256Hash,
                                      status: ev.processingStatus,
                                      onTap: () {
                                        showDialog(
                                          context: context,
                                          builder: (_) => EvidenceDetailDialog(evidence: ev),
                                        );
                                      },
                                    ),
                                    if (ev.receivedHops.isNotEmpty) ...[
                                      const SizedBox(height: 12),
                                      ReceivedHopChainWidget(hops: ev.receivedHops),
                                    ],
                                  ],
                                );
                              },
                            )),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
