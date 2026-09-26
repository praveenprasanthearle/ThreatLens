import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../providers/navigation_provider.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'severity_badge.dart';

class SecurityAlertsDialog extends StatelessWidget {
  const SecurityAlertsDialog({super.key});

  static void show(BuildContext context) {
    showDialog(
      context: context,
      barrierDismissible: true,
      builder: (_) => const SecurityAlertsDialog(),
    );
  }

  @override
  Widget build(BuildContext context) {
    final alerts = [
      {
        'severity': 'CRITICAL',
        'title': 'Active Quishing & QR Harvesting Defense',
        'desc': 'Passive heuristics engine is monitoring for suspicious embedded QR tokens across incoming MIME bodies.',
        'time': 'Active',
      },
      {
        'severity': 'HIGH',
        'title': 'DMARC Strict Enforcement Active',
        'desc': 'Inbound messages failing DKIM alignment and SPF checks are automatically flagged for quarantine.',
        'time': 'Enforced',
      },
      {
        'severity': 'LOW',
        'title': 'Cryptographic Chain of Custody Integrity',
        'desc': 'All stored forensic evidence artifacts are verified with SHA-256 integrity digests.',
        'time': 'Online',
      },
    ];

    return Dialog(
      backgroundColor: ThreatLensColors.surfaceCard,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: const BorderSide(color: ThreatLensColors.border),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 480),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              // Header
              Row(
                children: [
                  Container(
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: ThreatLensColors.primaryGold.withValues(alpha: 0.15),
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: const Icon(Icons.notifications_active_rounded, color: ThreatLensColors.primaryGold, size: 20),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      'Security Alerts & Telemetry',
                      style: ThreatLensTypography.titleLarge.copyWith(fontSize: 16),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close_rounded, size: 20, color: ThreatLensColors.textMuted),
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              Text(
                'Live threat detection notifications and operational telemetry monitors:',
                style: ThreatLensTypography.bodySmall,
              ),
              const SizedBox(height: 14),

              // Alerts List
              ListView.separated(
                shrinkWrap: true,
                physics: const NeverScrollableScrollPhysics(),
                itemCount: alerts.length,
                separatorBuilder: (_, _) => const SizedBox(height: 10),
                itemBuilder: (context, idx) {
                  final item = alerts[idx];
                  return Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: ThreatLensColors.surfaceElevated,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: ThreatLensColors.border),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Padding(
                          padding: const EdgeInsets.only(top: 2),
                          child: SeverityBadge(severity: item['severity']!, isCompact: true),
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Expanded(
                                    child: Text(
                                      item['title']!,
                                      style: ThreatLensTypography.titleMedium.copyWith(
                                        fontSize: 12.5,
                                        fontWeight: FontWeight.w700,
                                        color: ThreatLensColors.deepNavy,
                                      ),
                                      overflow: TextOverflow.ellipsis,
                                    ),
                                  ),
                                  const SizedBox(width: 6),
                                  Text(
                                    item['time']!,
                                    style: ThreatLensTypography.monoSmall.copyWith(
                                      fontSize: 10,
                                      color: ThreatLensColors.cyberCyan,
                                      fontWeight: FontWeight.bold,
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 4),
                              Text(
                                item['desc']!,
                                style: ThreatLensTypography.bodySmall.copyWith(
                                  fontSize: 11,
                                  color: ThreatLensColors.textSecondary,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  );
                },
              ),
              const SizedBox(height: 18),

              // Actions Footer
              Row(
                children: [
                  Expanded(
                    child: TextButton.icon(
                      onPressed: () {
                        Navigator.of(context).pop();
                        context.read<NavigationProvider>().setTab(NavigationTab.investigations);
                      },
                      icon: const Icon(Icons.folder_shared_outlined, size: 16),
                      label: const Text('View All Cases'),
                    ),
                  ),
                  const SizedBox(width: 8),
                  ElevatedButton(
                    onPressed: () => Navigator.of(context).pop(),
                    style: ElevatedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
                    ),
                    child: const Text('Acknowledge'),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}
