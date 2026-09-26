import 'package:flutter/material.dart';
import 'package:intl/intl.dart';
import 'package:provider/provider.dart';
import '../models/investigation_model.dart';
import '../providers/dashboard_provider.dart';
import '../providers/navigation_provider.dart';
import '../providers/auth_provider.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/glass_card.dart';
import '../widgets/severity_badge.dart';
import '../widgets/threat_distribution_chart.dart';
import '../widgets/threat_activity_chart.dart';
import '../widgets/responsive_layout.dart';
import '../widgets/pulsing_status_dot.dart';
import '../widgets/telemetry_waveform_widget.dart';
import 'new_investigation_dialog.dart';

class DashboardScreen extends StatefulWidget {
  const DashboardScreen({super.key});

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      context.read<DashboardProvider>().fetchDashboardStats();
    });
  }

  void _openNewInvestigationDialog() {
    showDialog(
      context: context,
      builder: (context) => const NewInvestigationDialog(),
    );
  }

  Widget _buildMetricCard({
    required String label,
    required String value,
    required IconData icon,
    required Color color,
    required String trend,
    required String comparison,
    required bool isPositiveTrend,
  }) {
    return GlassCard(
      padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Expanded(
                child: Text(
                  label.toUpperCase(),
                  style: ThreatLensTypography.bodySmall.copyWith(
                    fontWeight: FontWeight.w700,
                    fontSize: 10.5,
                    letterSpacing: 0.6,
                    color: ThreatLensColors.textMuted,
                  ),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              const SizedBox(width: 8),
              Container(
                padding: const EdgeInsets.all(7),
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.1),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: color.withValues(alpha: 0.2)),
                ),
                child: Icon(icon, color: color, size: 16),
              ),
            ],
          ),
          const SizedBox(height: 10),
          TweenAnimationBuilder<double>(
            tween: Tween<double>(begin: 0.0, end: 1.0),
            duration: const Duration(milliseconds: 450),
            curve: Curves.easeOutCubic,
            builder: (context, opacity, child) {
              return Opacity(
                opacity: opacity,
                child: Text(
                  value,
                  style: ThreatLensTypography.scoreDisplay.copyWith(
                    fontSize: 30,
                    fontWeight: FontWeight.w800,
                    color: ThreatLensColors.deepNavy,
                  ),
                ),
              );
            },
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                decoration: BoxDecoration(
                  color: isPositiveTrend
                      ? ThreatLensColors.severitySafeBg
                      : ThreatLensColors.severityHighBg,
                  borderRadius: BorderRadius.circular(4),
                ),
                child: Text(
                  trend,
                  style: ThreatLensTypography.monoSmall.copyWith(
                    fontSize: 10,
                    fontWeight: FontWeight.w700,
                    color: isPositiveTrend
                        ? ThreatLensColors.severitySafe
                        : ThreatLensColors.severityHigh,
                  ),
                ),
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  comparison,
                  style: ThreatLensTypography.bodySmall.copyWith(
                    fontSize: 10.5,
                    color: ThreatLensColors.textMuted,
                  ),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildHeroBanner(BuildContext context, AuthProvider authProvider, DashboardProvider dashProvider) {
    final userName = authProvider.currentUser?.fullName ?? 'Praveen';
    final isDemo = dashProvider.isDemoData;

    return GlassCard(
      padding: const EdgeInsets.all(24),
      backgroundColor: Colors.white.withValues(alpha: 0.82),
      child: Stack(
        children: [
          // Background subtle gold decorative highlight
          Positioned(
            right: -20,
            top: -20,
            child: Container(
              width: 180,
              height: 180,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                gradient: RadialGradient(
                  colors: [
                    ThreatLensColors.primaryGold.withValues(alpha: 0.12),
                    Colors.transparent,
                  ],
                ),
              ),
            ),
          ),
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              LayoutBuilder(
                builder: (context, heroConstraints) {
                  final isWide = heroConstraints.maxWidth > 740;
                  return Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      // ThreatLens Shield Icon
                      Container(
                        width: 48,
                        height: 48,
                        decoration: BoxDecoration(
                          color: Colors.white,
                          borderRadius: BorderRadius.circular(14),
                          border: Border.all(
                            color: ThreatLensColors.primaryGold.withValues(alpha: 0.6),
                            width: 1.2,
                          ),
                          boxShadow: [
                            BoxShadow(
                              color: ThreatLensColors.primaryGold.withValues(alpha: 0.18),
                              blurRadius: 14,
                              offset: const Offset(0, 3),
                            ),
                          ],
                        ),
                        child: const Center(
                          child: Icon(Icons.shield_rounded, color: ThreatLensColors.primaryGold, size: 26),
                        ),
                      ),
                      const SizedBox(width: 16),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              children: [
                                Text(
                                  'Good Morning, $userName',
                                  style: ThreatLensTypography.displayLarge.copyWith(
                                    fontSize: 24,
                                    color: ThreatLensColors.deepNavy,
                                  ),
                                ),
                                if (isDemo) ...[
                                  const SizedBox(width: 12),
                                  Container(
                                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                                    decoration: BoxDecoration(
                                      color: ThreatLensColors.goldSubtleBg,
                                      borderRadius: BorderRadius.circular(6),
                                      border: Border.all(color: ThreatLensColors.goldSubtleBorder),
                                    ),
                                    child: Text(
                                      'DEMO DATASET ACTIVE',
                                      style: ThreatLensTypography.monoSmall.copyWith(
                                        fontSize: 9.5,
                                        fontWeight: FontWeight.w700,
                                        color: ThreatLensColors.primaryGold,
                                      ),
                                    ),
                                  ),
                                ],
                              ],
                            ),
                            const SizedBox(height: 4),
                            Wrap(
                              crossAxisAlignment: WrapCrossAlignment.center,
                              spacing: 8,
                              children: [
                                Text(
                                  'Analyze. Investigate. Secure.',
                                  style: ThreatLensTypography.titleMedium.copyWith(
                                    color: ThreatLensColors.primaryGold,
                                    fontWeight: FontWeight.w600,
                                    fontSize: 13,
                                  ),
                                ),
                                Text(
                                  '•',
                                  style: TextStyle(color: ThreatLensColors.textMuted.withValues(alpha: 0.5)),
                                ),
                                Text(
                                  'AI-POWERED EMAIL THREAT DETECTION & FORENSICS',
                                  style: ThreatLensTypography.bodySmall.copyWith(
                                    fontSize: 11,
                                    letterSpacing: 0.6,
                                    fontWeight: FontWeight.w600,
                                    color: ThreatLensColors.textMuted,
                                  ),
                                ),
                              ],
                            ),
                            if (!isWide) ...[
                              const SizedBox(height: 12),
                              const TelemetryWaveformWidget(),
                            ],
                          ],
                        ),
                      ),
                      if (isWide) ...[
                        const SizedBox(width: 16),
                        const TelemetryWaveformWidget(),
                      ],
                    ],
                  );
                },
              ),
              const SizedBox(height: 18),
              const Divider(height: 1),
              const SizedBox(height: 16),

              // Action Bar in Hero
              Wrap(
                spacing: 12,
                runSpacing: 10,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  ElevatedButton.icon(
                    onPressed: _openNewInvestigationDialog,
                    icon: const Icon(Icons.add_moderator_rounded, size: 18),
                    label: const Text('NEW INVESTIGATION'),
                  ),
                  OutlinedButton.icon(
                    onPressed: () {
                      if (isDemo) {
                        dashProvider.resetToLiveTelemetry();
                      } else {
                        dashProvider.loadDemoDataset();
                      }
                    },
                    icon: Icon(
                      isDemo ? Icons.refresh_rounded : Icons.science_outlined,
                      size: 17,
                      color: ThreatLensColors.primaryGold,
                    ),
                    label: Text(
                      isDemo ? 'Switch to Live Telemetry' : 'Load Demo Dataset',
                      style: ThreatLensTypography.bodyMedium.copyWith(
                        fontWeight: FontWeight.w600,
                        color: ThreatLensColors.deepNavy,
                      ),
                    ),
                  ),
                  Text(
                    isDemo
                        ? 'Showing 6 synthetic corpus scenarios (Quishing, Macro, BEC, Lookalike, DKIM, Safe).'
                        : 'Explore with pre-built sample investigations and threat scenarios.',
                    style: ThreatLensTypography.bodySmall.copyWith(
                      fontSize: 11.5,
                      color: ThreatLensColors.textMuted,
                    ),
                  ),
                ],
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildRecentInvestigationsTable(List<InvestigationModel> recentInvs) {
    return GlassCard(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'RECENT INVESTIGATIONS',
                      style: ThreatLensTypography.titleMedium.copyWith(
                        fontWeight: FontWeight.w700,
                        fontSize: 14,
                        color: ThreatLensColors.deepNavy,
                      ),
                      overflow: TextOverflow.ellipsis,
                    ),
                    const SizedBox(height: 2),
                    Text(
                      'Forensic case registry & live threat telemetry',
                      style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              TextButton.icon(
                onPressed: () {
                  context.read<NavigationProvider>().setTab(NavigationTab.investigations);
                },
                icon: const Icon(Icons.arrow_forward_rounded, size: 14),
                label: const Text('View All Cases'),
              ),
            ],
          ),
          const SizedBox(height: 16),
          if (recentInvs.isEmpty)
            Container(
              padding: const EdgeInsets.symmetric(vertical: 36),
              alignment: Alignment.center,
              child: Column(
                children: [
                  const Icon(Icons.inbox_rounded, size: 36, color: ThreatLensColors.textSubtle),
                  const SizedBox(height: 10),
                  Text(
                    'No Security Investigations Created Yet',
                    style: ThreatLensTypography.titleMedium.copyWith(color: ThreatLensColors.textSecondary),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Create a new case or click "Load Demo Dataset" to populate synthetic test corpus.',
                    style: ThreatLensTypography.bodySmall,
                  ),
                ],
              ),
            )
          else
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: DataTable(
                columnSpacing: 22,
                horizontalMargin: 0,
                headingTextStyle: ThreatLensTypography.bodySmall.copyWith(
                  fontWeight: FontWeight.w700,
                  color: ThreatLensColors.textMuted,
                  fontSize: 10.5,
                  letterSpacing: 0.5,
                ),
                columns: const [
                  DataColumn(label: Text('CASE ID')),
                  DataColumn(label: Text('SUBJECT / CASE TITLE')),
                  DataColumn(label: Text('TYPE')),
                  DataColumn(label: Text('SEVERITY')),
                  DataColumn(label: Text('STATUS')),
                  DataColumn(label: Text('CREATED')),
                  DataColumn(label: Text('ACTION')),
                ],
                rows: recentInvs.take(6).map((inv) {
                  final formattedDate = DateFormat('dd MMM • HH:mm').format(inv.createdAt);
                  final typeLabel = inv.attackTypes.isNotEmpty
                      ? inv.attackTypes.first
                      : (inv.classification != 'PENDING' ? inv.classification : 'Forensics');

                  return DataRow(
                    cells: [
                      DataCell(
                        Text(
                          inv.id,
                          style: ThreatLensTypography.monoSmall.copyWith(
                            fontWeight: FontWeight.w600,
                            color: ThreatLensColors.primaryGold,
                          ),
                        ),
                      ),
                      DataCell(
                        ConstrainedBox(
                          constraints: const BoxConstraints(maxWidth: 260),
                          child: Text(
                            inv.title,
                            style: ThreatLensTypography.bodyMedium.copyWith(
                              fontWeight: FontWeight.w600,
                              color: ThreatLensColors.deepNavy,
                            ),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                      ),
                      DataCell(
                        Container(
                          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                          decoration: BoxDecoration(
                            color: ThreatLensColors.surfaceElevated,
                            borderRadius: BorderRadius.circular(6),
                            border: Border.all(color: ThreatLensColors.border),
                          ),
                          child: Text(
                            typeLabel,
                            style: ThreatLensTypography.bodySmall.copyWith(
                              fontSize: 10.5,
                              color: ThreatLensColors.textSecondary,
                            ),
                          ),
                        ),
                      ),
                      DataCell(
                        SeverityBadge(severity: inv.severity, isCompact: true),
                      ),
                      DataCell(
                        Text(
                          inv.status,
                          style: ThreatLensTypography.monoSmall.copyWith(
                            fontSize: 10.5,
                            fontWeight: FontWeight.w600,
                            color: ThreatLensColors.textMuted,
                          ),
                        ),
                      ),
                      DataCell(
                        Text(
                          formattedDate,
                          style: ThreatLensTypography.monoSmall.copyWith(
                            fontSize: 10.5,
                            color: ThreatLensColors.textMuted,
                          ),
                        ),
                      ),
                      DataCell(
                        InkWell(
                          onTap: () {
                            context.read<NavigationProvider>().setTab(NavigationTab.investigations);
                          },
                          borderRadius: BorderRadius.circular(6),
                          child: Container(
                            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                            decoration: BoxDecoration(
                              color: ThreatLensColors.goldSubtleBg,
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: ThreatLensColors.goldSubtleBorder),
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                Text(
                                  'Inspect',
                                  style: ThreatLensTypography.bodySmall.copyWith(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w700,
                                    color: ThreatLensColors.primaryGold,
                                  ),
                                ),
                                const SizedBox(width: 4),
                                const Icon(Icons.chevron_right_rounded, size: 14, color: ThreatLensColors.primaryGold),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ],
                  );
                }).toList(),
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildThreatActivityPanel(List<InvestigationModel> recentInvs, bool isDemo) {
    if (recentInvs.isEmpty && !isDemo) {
      return GlassCard(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  'THREAT ACTIVITY',
                  style: ThreatLensTypography.titleMedium.copyWith(
                    fontWeight: FontWeight.w700,
                    fontSize: 13,
                    color: ThreatLensColors.deepNavy,
                  ),
                ),
                const Icon(Icons.bolt_rounded, size: 16, color: ThreatLensColors.textMuted),
              ],
            ),
            const SizedBox(height: 18),
            Container(
              padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 12),
              alignment: Alignment.center,
              child: Column(
                children: [
                  const Icon(Icons.shield_outlined, size: 30, color: ThreatLensColors.textSubtle),
                  const SizedBox(height: 8),
                  Text(
                    'No Threat Activity Recorded',
                    style: ThreatLensTypography.titleMedium.copyWith(fontSize: 13, color: ThreatLensColors.textSecondary),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Ingest an email via Scanner or load the demo dataset to view activity.',
                    style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11),
                    textAlign: TextAlign.center,
                  ),
                ],
              ),
            ),
          ],
        ),
      );
    }

    final activities = recentInvs.isNotEmpty
        ? recentInvs.take(6).map((inv) {
            final now = DateTime.now();
            final diff = now.difference(inv.createdAt);
            String timeStr;
            if (diff.inMinutes < 60) {
              timeStr = '${diff.inMinutes.clamp(1, 60)}m ago';
            } else if (diff.inHours < 24) {
              timeStr = '${diff.inHours}h ago';
            } else {
              timeStr = '${diff.inDays}d ago';
            }

            final attack = inv.attackTypes.isNotEmpty ? inv.attackTypes.first : inv.classification;
            return {
              'severity': inv.severity,
              'event': attack,
              'desc': inv.title,
              'time': timeStr,
            };
          }).toList()
        : [
            {
              'severity': 'CRITICAL',
              'event': 'Executive Impersonation',
              'desc': 'CEO wire transfer settlement lure detected with Reply-To diversion.',
              'time': '10m ago',
            },
            {
              'severity': 'CRITICAL',
              'event': 'Quishing Attempt',
              'desc': 'QR code resolved to credential phishing domain under SPF forgery.',
              'time': '42m ago',
            },
            {
              'severity': 'CRITICAL',
              'event': 'Macro Attachment',
              'desc': 'Weaponized .docm payload intercepted with VBA macro detonation.',
              'time': '2h ago',
            },
            {
              'severity': 'HIGH',
              'event': 'Lookalike Domain',
              'desc': 'Subdomain masquerade microsoft.com.auth-service.xyz flagged.',
              'time': '4h ago',
            },
            {
              'severity': 'LOW',
              'event': 'Weak DKIM Key',
              'desc': 'Deprecated 512-bit RSA signature identified on incoming relay.',
              'time': '1d ago',
            },
            {
              'severity': 'SAFE',
              'event': 'Authentication Valid',
              'desc': 'Corporate communication verified with clean SPF/DKIM/DMARC pass.',
              'time': '2d ago',
            },
          ];

    return GlassCard(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  Text(
                    'THREAT ACTIVITY',
                    style: ThreatLensTypography.titleMedium.copyWith(
                      fontWeight: FontWeight.w700,
                      fontSize: 13,
                      color: ThreatLensColors.deepNavy,
                    ),
                  ),
                  if (isDemo) ...[
                    const SizedBox(width: 8),
                    Container(
                      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                      decoration: BoxDecoration(
                        color: ThreatLensColors.goldSubtleBg,
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: ThreatLensColors.goldSubtleBorder),
                      ),
                      child: Text(
                        'DEMO CORPUS',
                        style: ThreatLensTypography.monoSmall.copyWith(
                          fontSize: 8.5,
                          fontWeight: FontWeight.w700,
                          color: ThreatLensColors.primaryGold,
                        ),
                      ),
                    ),
                  ],
                ],
              ),
              const Icon(Icons.bolt_rounded, size: 16, color: ThreatLensColors.primaryGold),
            ],
          ),
          const SizedBox(height: 14),
          ListView.separated(
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            itemCount: activities.length,
            separatorBuilder: (_, _) => const Divider(height: 16),
            itemBuilder: (context, index) {
              final item = activities[index];
              return Row(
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
                          mainAxisAlignment: MainAxisAlignment.spaceBetween,
                          children: [
                            Expanded(
                              child: Text(
                                item['event']!,
                                style: ThreatLensTypography.titleMedium.copyWith(
                                  fontSize: 12.5,
                                  fontWeight: FontWeight.w700,
                                  color: ThreatLensColors.deepNavy,
                                ),
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                            const SizedBox(width: 8),
                            Text(
                              item['time']!,
                              style: ThreatLensTypography.monoSmall.copyWith(
                                fontSize: 10,
                                color: ThreatLensColors.textMuted,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 2),
                        Text(
                          item['desc']!,
                          style: ThreatLensTypography.bodySmall.copyWith(
                            fontSize: 11,
                            color: ThreatLensColors.textSecondary,
                          ),
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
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
    );
  }

  Widget _buildLiveThreatFeedPanel(List<InvestigationModel> recentInvs, bool isDemo) {
    final hasData = recentInvs.isNotEmpty || isDemo;

    if (!hasData) {
      return GlassCard(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  'LIVE THREAT FEED',
                  style: ThreatLensTypography.titleMedium.copyWith(
                    fontWeight: FontWeight.w700,
                    fontSize: 13,
                    color: ThreatLensColors.deepNavy,
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                  decoration: BoxDecoration(
                    color: ThreatLensColors.surfaceElevated,
                    borderRadius: BorderRadius.circular(4),
                    border: Border.all(color: ThreatLensColors.border),
                  ),
                  child: Text(
                    'STANDBY',
                    style: ThreatLensTypography.monoSmall.copyWith(
                      fontSize: 9.5,
                      fontWeight: FontWeight.bold,
                      color: ThreatLensColors.textMuted,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 18),
            Container(
              padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 12),
              alignment: Alignment.center,
              child: Column(
                children: [
                  const Icon(Icons.stream_rounded, size: 30, color: ThreatLensColors.textSubtle),
                  const SizedBox(height: 8),
                  Text(
                    'Telemetry Stream Idle',
                    style: ThreatLensTypography.titleMedium.copyWith(fontSize: 13, color: ThreatLensColors.textSecondary),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    'Real-time IOC detection stream activates when mail artifacts are scanned.',
                    style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11),
                    textAlign: TextAlign.center,
                  ),
                ],
              ),
            ),
          ],
        ),
      );
    }

    final feedItems = recentInvs.isNotEmpty
        ? recentInvs.take(5).map((inv) {
            Color color;
            IconData icon;
            if (inv.severity == 'CRITICAL') {
              color = ThreatLensColors.severityCritical;
              icon = Icons.warning_rounded;
            } else if (inv.severity == 'HIGH') {
              color = ThreatLensColors.severityHigh;
              icon = Icons.crisis_alert_rounded;
            } else if (inv.severity == 'SAFE') {
              color = ThreatLensColors.severitySafe;
              icon = Icons.verified_user_outlined;
            } else {
              color = ThreatLensColors.cyberCyan;
              icon = Icons.shield_outlined;
            }

            return {
              'title': 'Forensic Case ${inv.id}',
              'detail': '${inv.title} (${inv.severity})',
              'type': inv.classification,
              'icon': icon,
              'color': color,
            };
          }).toList()
        : [
            {
              'title': 'New phishing domain detected',
              'detail': 'microsoft.com.auth-service.xyz',
              'type': 'Domain',
              'icon': Icons.public_off_rounded,
              'color': ThreatLensColors.severityCritical,
            },
            {
              'title': 'C2 IP address identified',
              'detail': '198.51.100.44:8080 (MTA Hop 2)',
              'type': 'IP',
              'icon': Icons.router_rounded,
              'color': ThreatLensColors.severityHigh,
            },
            {
              'title': 'Malware signature matched',
              'detail': '249984dcd23431ce... (SHA-256)',
              'type': 'Hash',
              'icon': Icons.tag_rounded,
              'color': ThreatLensColors.severityCritical,
            },
            {
              'title': 'Threat intelligence update',
              'detail': '24 new IOC rules synced to matrix',
              'type': 'Intel',
              'icon': Icons.sync_rounded,
              'color': ThreatLensColors.cyberCyan,
            },
            {
              'title': 'Forensic report generated',
              'detail': 'Case #INV-2026-0001 digest certified',
              'type': 'Audit',
              'icon': Icons.verified_user_outlined,
              'color': ThreatLensColors.severitySafe,
            },
          ];

    return GlassCard(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                'LIVE THREAT FEED',
                style: ThreatLensTypography.titleMedium.copyWith(
                  fontWeight: FontWeight.w700,
                  fontSize: 13,
                  color: ThreatLensColors.deepNavy,
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                decoration: BoxDecoration(
                  color: ThreatLensColors.severitySafeBg,
                  borderRadius: BorderRadius.circular(4),
                  border: Border.all(
                    color: ThreatLensColors.severitySafe.withValues(alpha: 0.3),
                    width: 0.8,
                  ),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const PulsingStatusDot(
                      size: 5.5,
                      maxPulseRadius: 11,
                      period: Duration(milliseconds: 2500),
                      color: ThreatLensColors.severitySafe,
                    ),
                    const SizedBox(width: 5),
                    Text(
                      'LIVE FEED',
                      style: ThreatLensTypography.monoSmall.copyWith(
                        fontSize: 9.5,
                        fontWeight: FontWeight.bold,
                        color: ThreatLensColors.severitySafe,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          ListView.separated(
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            itemCount: feedItems.length,
            separatorBuilder: (_, _) => const Divider(height: 14),
            itemBuilder: (context, index) {
              final item = feedItems[index];
              final color = item['color'] as Color;

              return TweenAnimationBuilder<double>(
                tween: Tween<double>(begin: 0.0, end: 1.0),
                duration: Duration(milliseconds: 260 + (index * 30).clamp(0, 140)),
                curve: Curves.easeOutCubic,
                builder: (context, animVal, child) {
                  return Opacity(
                    opacity: animVal,
                    child: Transform.translate(
                      offset: Offset(0, 6 * (1.0 - animVal)),
                      child: child,
                    ),
                  );
                },
                child: Row(
                  children: [
                    Container(
                      padding: const EdgeInsets.all(6),
                      decoration: BoxDecoration(
                        color: color.withValues(alpha: 0.1),
                        borderRadius: BorderRadius.circular(6),
                      ),
                      child: Icon(item['icon'] as IconData, size: 14, color: color),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            item['title'] as String,
                            style: ThreatLensTypography.bodySmall.copyWith(
                              fontSize: 11.5,
                              fontWeight: FontWeight.w600,
                              color: ThreatLensColors.deepNavy,
                            ),
                          ),
                          Text(
                            item['detail'] as String,
                            style: ThreatLensTypography.monoSmall.copyWith(
                              fontSize: 10,
                              color: ThreatLensColors.textMuted,
                            ),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final dashboardProvider = context.watch<DashboardProvider>();
    final authProvider = context.watch<AuthProvider>();
    final stats = dashboardProvider.stats;
    final isDesktop = ResponsiveLayout.isDesktop(context);

    if (dashboardProvider.isLoading && stats == null) {
      return const Center(
        child: CircularProgressIndicator(color: ThreatLensColors.primaryGold),
      );
    }

    final overview = stats?.overview;
    final distribution = stats?.distribution ?? [];
    final recentInvs = stats?.recentInvestigations ?? [];
    final isDemo = dashboardProvider.isDemoData;

    return RefreshIndicator(
      onRefresh: () => dashboardProvider.fetchDashboardStats(),
      color: ThreatLensColors.primaryGold,
      backgroundColor: ThreatLensColors.surfaceCard,
      child: SingleChildScrollView(
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 24),
        physics: const AlwaysScrollableScrollPhysics(),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Top Hero Banner
            _buildHeroBanner(context, authProvider, dashboardProvider),
            const SizedBox(height: 20),

            // 4 Key Metric Cards (Honest numbers from API, no fake fallbacks)
            LayoutBuilder(
              builder: (context, constraints) {
                final crossAxisCount = constraints.maxWidth >= 900 ? 4 : (constraints.maxWidth >= 500 ? 2 : 1);
                return GridView.count(
                  crossAxisCount: crossAxisCount,
                  shrinkWrap: true,
                  physics: const NeverScrollableScrollPhysics(),
                  crossAxisSpacing: 16,
                  mainAxisSpacing: 16,
                  childAspectRatio: crossAxisCount == 4 ? 1.75 : 2.1,
                  children: [
                    _buildMetricCard(
                      label: 'Total Scans',
                      value: '${overview?.emailsAnalyzed ?? 0}',
                      icon: Icons.radar_rounded,
                      color: ThreatLensColors.primaryGold,
                      trend: overview != null ? '↑ ${overview.emailsAnalyzed}' : '0',
                      comparison: isDemo ? 'synthetic telemetry' : 'verified forensic scans',
                      isPositiveTrend: true,
                    ),
                    _buildMetricCard(
                      label: 'Threats Detected',
                      value: '${overview?.threatsDetected ?? 0}',
                      icon: Icons.shield_outlined,
                      color: ThreatLensColors.severityHigh,
                      trend: overview != null ? '${overview.threatsDetected} flagged' : '0',
                      comparison: isDemo ? 'corpus scenarios' : 'identified threats',
                      isPositiveTrend: (overview?.threatsDetected ?? 0) == 0,
                    ),
                    _buildMetricCard(
                      label: 'Critical Cases',
                      value: '${overview?.criticalThreats ?? 0}',
                      icon: Icons.crisis_alert_rounded,
                      color: ThreatLensColors.severityCritical,
                      trend: overview != null ? '${overview.criticalThreats} critical' : '0',
                      comparison: 'urgent analyst triage',
                      isPositiveTrend: (overview?.criticalThreats ?? 0) == 0,
                    ),
                    _buildMetricCard(
                      label: 'Active Investigations',
                      value: '${overview?.openInvestigations ?? 0}',
                      icon: Icons.folder_shared_outlined,
                      color: ThreatLensColors.cyberCyan,
                      trend: overview != null ? '${overview.openInvestigations} active' : '0',
                      comparison: 'open forensic dossiers',
                      isPositiveTrend: true,
                    ),
                  ],
                );
              },
            ),
            const SizedBox(height: 20),

            // Analytics Section (Distribution & Activity)
            if (isDesktop) ...[
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    flex: 1,
                    child: ThreatDistributionChart(distribution: distribution),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    flex: 1,
                    child: ThreatActivityChart(activity: stats?.activity ?? []),
                  ),
                ],
              ),
            ] else ...[
              ThreatDistributionChart(distribution: distribution),
              const SizedBox(height: 16),
              ThreatActivityChart(activity: stats?.activity ?? []),
            ],
            const SizedBox(height: 20),

            // Main Content Split: Recent Investigations on Left, Threat Activity & Live Feed on Right
            if (isDesktop) ...[
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    flex: 7,
                    child: _buildRecentInvestigationsTable(recentInvs),
                  ),
                  const SizedBox(width: 16),
                  Expanded(
                    flex: 4,
                    child: Column(
                      children: [
                        _buildThreatActivityPanel(recentInvs, isDemo),
                        const SizedBox(height: 16),
                        _buildLiveThreatFeedPanel(recentInvs, isDemo),
                      ],
                    ),
                  ),
                ],
              ),
            ] else ...[
              _buildRecentInvestigationsTable(recentInvs),
              const SizedBox(height: 16),
              _buildThreatActivityPanel(recentInvs, isDemo),
              const SizedBox(height: 16),
              _buildLiveThreatFeedPanel(recentInvs, isDemo),
            ],
          ],
        ),
      ),
    );
  }
}
