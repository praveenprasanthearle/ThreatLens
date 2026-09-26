import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../models/investigation_model.dart';
import '../providers/dashboard_provider.dart';
import '../services/investigation_service.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/glass_card.dart';
import '../widgets/investigation_card.dart';
import 'new_investigation_dialog.dart';
import 'investigation_detail_screen.dart';

class InvestigationsScreen extends StatefulWidget {
  const InvestigationsScreen({super.key});

  @override
  State<InvestigationsScreen> createState() => _InvestigationsScreenState();
}

class _InvestigationsScreenState extends State<InvestigationsScreen> {
  final InvestigationService _invService = InvestigationService();

  List<InvestigationModel> _investigations = [];
  InvestigationModel? _selectedInvestigation;
  bool _isLoading = true;
  String? _statusFilter;
  String? _severityFilter;
  String _searchQuery = '';

  static const List<String> _severityFilters = [
    'ALL',
    'CRITICAL',
    'HIGH',
    'SUSPICIOUS',
    'LOW',
    'SAFE',
  ];

  @override
  void initState() {
    super.initState();
    _fetch();
  }

  Future<void> _fetch() async {
    setState(() => _isLoading = true);
    try {
      final items = await _invService.listInvestigations(status: _statusFilter);
      setState(() {
        _investigations = items;
        _isLoading = false;
        if (_selectedInvestigation != null) {
          final match = items.where((i) => i.id == _selectedInvestigation!.id).firstOrNull;
          _selectedInvestigation = match;
        }
      });
    } catch (_) {
      setState(() => _isLoading = false);
    }
  }

  List<InvestigationModel> get _activeInvestigations {
    final dashProvider = context.watch<DashboardProvider>();
    // If backend has 0 cases but user loaded demo dataset, use demo investigations
    if (_investigations.isEmpty && dashProvider.isDemoData && dashProvider.stats != null) {
      return dashProvider.stats!.recentInvestigations;
    }
    return _investigations;
  }

  List<InvestigationModel> get _filteredInvestigations {
    var list = _activeInvestigations;
    if (_severityFilter != null && _severityFilter != 'ALL') {
      list = list.where((i) => i.severity.toUpperCase() == _severityFilter!.toUpperCase()).toList();
    }
    if (_searchQuery.isNotEmpty) {
      list = list.where((i) {
        return i.title.toLowerCase().contains(_searchQuery.toLowerCase()) ||
            i.id.toLowerCase().contains(_searchQuery.toLowerCase()) ||
            i.classification.toLowerCase().contains(_searchQuery.toLowerCase());
      }).toList();
    }
    return list;
  }

  @override
  Widget build(BuildContext context) {
    if (_selectedInvestigation != null) {
      return InvestigationDetailScreen(
        investigation: _selectedInvestigation!,
        onBack: () {
          setState(() => _selectedInvestigation = null);
          _fetch();
        },
      );
    }

    final displayedList = _filteredInvestigations;

    return RefreshIndicator(
      onRefresh: _fetch,
      color: ThreatLensColors.primaryGold,
      backgroundColor: ThreatLensColors.surfaceCard,
      child: SingleChildScrollView(
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 24),
        physics: const AlwaysScrollableScrollPhysics(),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Header Row
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Forensic Investigations',
                      style: ThreatLensTypography.displayLarge.copyWith(
                        fontSize: 22,
                        color: ThreatLensColors.deepNavy,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'Active incident & email threat forensic case registry',
                      style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11.5),
                    ),
                  ],
                ),
                ElevatedButton.icon(
                  onPressed: () {
                    showDialog(
                      context: context,
                      builder: (_) => const NewInvestigationDialog(),
                    ).then((_) => _fetch());
                  },
                  icon: const Icon(Icons.add_moderator_rounded, size: 17),
                  label: const Text('NEW CASE'),
                ),
              ],
            ),
            const SizedBox(height: 20),

            // Search and Status Filters Card
            GlassCard(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
              child: Row(
                children: [
                  const Icon(Icons.search_rounded, color: ThreatLensColors.textMuted, size: 20),
                  const SizedBox(width: 10),
                  Expanded(
                    child: TextField(
                      style: ThreatLensTypography.bodyMedium.copyWith(color: ThreatLensColors.textPrimary),
                      decoration: InputDecoration(
                        hintText: 'Search by case ID, subject, or threat vector...',
                        hintStyle: ThreatLensTypography.bodySmall.copyWith(color: ThreatLensColors.textSubtle),
                        isDense: true,
                        filled: false,
                        border: InputBorder.none,
                        enabledBorder: InputBorder.none,
                        focusedBorder: InputBorder.none,
                        contentPadding: EdgeInsets.zero,
                      ),
                      onChanged: (val) {
                        setState(() => _searchQuery = val);
                      },
                    ),
                  ),
                  const SizedBox(width: 14),
                  Container(
                    height: 24,
                    width: 1,
                    color: ThreatLensColors.border,
                  ),
                  const SizedBox(width: 14),
                  DropdownButtonHideUnderline(
                    child: DropdownButton<String?>(
                      value: _statusFilter,
                      dropdownColor: ThreatLensColors.surfaceCard,
                      style: ThreatLensTypography.bodySmall.copyWith(
                        color: ThreatLensColors.deepNavy,
                        fontWeight: FontWeight.w600,
                      ),
                      hint: Text('All Statuses', style: ThreatLensTypography.bodySmall),
                      items: const [
                        DropdownMenuItem(value: null, child: Text('All Statuses')),
                        DropdownMenuItem(value: 'OPEN', child: Text('Open Cases')),
                        DropdownMenuItem(value: 'IN_PROGRESS', child: Text('In Progress')),
                        DropdownMenuItem(value: 'CLOSED', child: Text('Closed')),
                      ],
                      onChanged: (val) {
                        setState(() => _statusFilter = val);
                        _fetch();
                      },
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 14),

            // Clean Severity Filter Pills Row
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: _severityFilters.map((sev) {
                  final isSelected = (_severityFilter == null && sev == 'ALL') || _severityFilter == sev;
                  final color = sev == 'ALL' ? ThreatLensColors.primaryGold : ThreatLensColors.getSeverityColor(sev);
                  final bg = sev == 'ALL' ? ThreatLensColors.goldSubtleBg : ThreatLensColors.getSeverityBg(sev);
                  final border = sev == 'ALL' ? ThreatLensColors.goldSubtleBorder : ThreatLensColors.getSeverityBorder(sev);

                  return Padding(
                    padding: const EdgeInsets.only(right: 8),
                    child: InkWell(
                      onTap: () {
                        setState(() {
                          _severityFilter = sev == 'ALL' ? null : sev;
                        });
                      },
                      borderRadius: BorderRadius.circular(16),
                      child: AnimatedContainer(
                        duration: const Duration(milliseconds: 150),
                        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                        decoration: BoxDecoration(
                          color: isSelected ? bg : Colors.white.withValues(alpha: 0.8),
                          borderRadius: BorderRadius.circular(16),
                          border: Border.all(
                            color: isSelected ? border : ThreatLensColors.border,
                            width: isSelected ? 1.5 : 1,
                          ),
                          boxShadow: isSelected
                              ? [
                                  BoxShadow(
                                    color: color.withValues(alpha: 0.14),
                                    blurRadius: 6,
                                    offset: const Offset(0, 2),
                                  ),
                                ]
                              : null,
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            if (sev != 'ALL') ...[
                              Container(
                                width: 6,
                                height: 6,
                                decoration: BoxDecoration(
                                  shape: BoxShape.circle,
                                  color: color,
                                ),
                              ),
                              const SizedBox(width: 6),
                            ],
                            Text(
                              sev,
                              style: ThreatLensTypography.badgeText.copyWith(
                                color: isSelected ? color : ThreatLensColors.textMuted,
                                fontSize: 11,
                                fontWeight: isSelected ? FontWeight.w700 : FontWeight.w500,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  );
                }).toList(),
              ),
            ),
            const SizedBox(height: 20),

            if (_isLoading) ...[
              const Center(
                child: Padding(
                  padding: EdgeInsets.all(50),
                  child: CircularProgressIndicator(color: ThreatLensColors.primaryGold),
                ),
              ),
            ] else if (displayedList.isEmpty) ...[
              GlassCard(
                padding: const EdgeInsets.all(40),
                child: Center(
                  child: Column(
                    children: [
                      const Icon(Icons.folder_open_rounded, size: 44, color: ThreatLensColors.textSubtle),
                      const SizedBox(height: 12),
                      Text(
                        'No Cases Found',
                        style: ThreatLensTypography.titleMedium.copyWith(color: ThreatLensColors.deepNavy),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        _searchQuery.isNotEmpty
                            ? 'No cases match your search query "$_searchQuery".'
                            : 'Click "New Case" or load the Demo Dataset on the Dashboard to get started.',
                        style: ThreatLensTypography.bodySmall,
                      ),
                    ],
                  ),
                ),
              ),
            ] else ...[
              ListView.separated(
                shrinkWrap: true,
                physics: const NeverScrollableScrollPhysics(),
                itemCount: displayedList.length,
                separatorBuilder: (_, _) => const SizedBox(height: 12),
                itemBuilder: (context, index) {
                  final inv = displayedList[index];
                  return InvestigationCard(
                    investigation: inv,
                    onTap: () {
                      setState(() => _selectedInvestigation = inv);
                    },
                  );
                },
              ),
            ],
          ],
        ),
      ),
    );
  }
}
