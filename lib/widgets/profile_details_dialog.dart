import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../providers/auth_provider.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'pulsing_status_dot.dart';

class ProfileDetailsDialog extends StatelessWidget {
  const ProfileDetailsDialog({super.key});

  Widget _buildInfoRow({
    required IconData icon,
    required String label,
    required String value,
    Widget? trailing,
  }) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: ThreatLensColors.surfaceElevated,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: ThreatLensColors.border),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(icon, size: 16, color: ThreatLensColors.primaryGold),
              const SizedBox(width: 10),
              Text(
                label,
                style: ThreatLensTypography.bodySmall.copyWith(
                  color: ThreatLensColors.textMuted,
                  fontWeight: FontWeight.w600,
                  fontSize: 11,
                ),
              ),
            ],
          ),
          const SizedBox(width: 8),
          Flexible(
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (trailing != null) ...[
                  trailing,
                  const SizedBox(width: 6),
                ],
                Flexible(
                  child: Text(
                    value,
                    style: ThreatLensTypography.bodyMedium.copyWith(
                      color: ThreatLensColors.deepNavy,
                      fontWeight: FontWeight.w700,
                      fontSize: 12,
                    ),
                    overflow: TextOverflow.ellipsis,
                    maxLines: 1,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final authProvider = context.watch<AuthProvider>();
    final user = authProvider.currentUser;
    final displayName = user?.fullName.isNotEmpty == true ? user!.fullName : 'SOC Analyst';
    final role = user?.role.isNotEmpty == true
        ? (user!.role.toLowerCase() == 'admin' ? 'Security Administrator' : 'SOC Analyst')
        : 'SOC Analyst';
    const department = 'Security Operations';
    final email = user?.email.isNotEmpty == true ? user!.email : 'soc.analyst@threatlens.internal';
    final initial = displayName.isNotEmpty ? displayName.substring(0, 1).toUpperCase() : 'S';

    return Dialog(
      backgroundColor: ThreatLensColors.surfaceCard,
      elevation: 16,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(18),
        side: const BorderSide(color: ThreatLensColors.border, width: 1.2),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 440),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              // Dialog Header
              Row(
                children: [
                  Container(
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: ThreatLensColors.goldSubtleBg,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: ThreatLensColors.goldSubtleBorder),
                    ),
                    child: const Icon(
                      Icons.manage_accounts_rounded,
                      color: ThreatLensColors.primaryGold,
                      size: 18,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      'Analyst Profile & Session',
                      style: ThreatLensTypography.titleLarge.copyWith(
                        fontSize: 16,
                        fontWeight: FontWeight.w700,
                      ),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  IconButton(
                    key: const Key('profile_dialog_close_button'),
                    icon: const Icon(Icons.close_rounded, color: ThreatLensColors.textMuted, size: 20),
                    tooltip: 'Close',
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                ],
              ),
              const SizedBox(height: 18),

              // Profile Card Hero
              Container(
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  color: Colors.white,
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(color: ThreatLensColors.border),
                  boxShadow: [
                    BoxShadow(
                      color: Colors.black.withValues(alpha: 0.02),
                      blurRadius: 10,
                      offset: const Offset(0, 2),
                    ),
                  ],
                ),
                child: Row(
                  children: [
                    Container(
                      width: 52,
                      height: 52,
                      decoration: BoxDecoration(
                        color: ThreatLensColors.goldSubtleBg,
                        shape: BoxShape.circle,
                        border: Border.all(
                          color: ThreatLensColors.primaryGold.withValues(alpha: 0.6),
                          width: 1.5,
                        ),
                        boxShadow: [
                          BoxShadow(
                            color: ThreatLensColors.primaryGold.withValues(alpha: 0.12),
                            blurRadius: 8,
                            offset: const Offset(0, 2),
                          ),
                        ],
                      ),
                      child: Center(
                        child: Text(
                          initial,
                          style: ThreatLensTypography.displayLarge.copyWith(
                            color: ThreatLensColors.primaryGold,
                            fontWeight: FontWeight.bold,
                            fontSize: 22,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: 16),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            displayName,
                            style: ThreatLensTypography.displayMedium.copyWith(
                              fontSize: 17,
                              fontWeight: FontWeight.w800,
                              color: ThreatLensColors.deepNavy,
                            ),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          const SizedBox(height: 4),
                          Wrap(
                            crossAxisAlignment: WrapCrossAlignment.center,
                            spacing: 8,
                            runSpacing: 4,
                            children: [
                              Container(
                                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                                decoration: BoxDecoration(
                                  color: ThreatLensColors.goldSubtleBg,
                                  borderRadius: BorderRadius.circular(4),
                                  border: Border.all(color: ThreatLensColors.goldSubtleBorder),
                                ),
                                child: Text(
                                  role,
                                  style: ThreatLensTypography.monoSmall.copyWith(
                                    fontSize: 9.5,
                                    fontWeight: FontWeight.w700,
                                    color: ThreatLensColors.primaryGold,
                                  ),
                                ),
                              ),
                              Text(
                                department,
                                style: ThreatLensTypography.bodySmall.copyWith(
                                  fontSize: 11,
                                  color: ThreatLensColors.textMuted,
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 18),

              // Section Label
              Text(
                'ACCOUNT & SESSION DETAILS',
                style: ThreatLensTypography.sectionHeader.copyWith(fontSize: 11),
              ),
              const SizedBox(height: 10),

              // Detail Rows
              _buildInfoRow(
                icon: Icons.shield_outlined,
                label: 'Operational Role',
                value: role,
              ),
              const SizedBox(height: 8),
              _buildInfoRow(
                icon: Icons.business_rounded,
                label: 'Division',
                value: department,
              ),
              const SizedBox(height: 8),
              _buildInfoRow(
                icon: Icons.alternate_email_rounded,
                label: 'Identity / Email',
                value: email,
              ),
              const SizedBox(height: 8),
              _buildInfoRow(
                icon: Icons.wifi_tethering_rounded,
                label: 'System Status',
                value: 'Online',
                trailing: const PulsingStatusDot(
                  size: 5,
                  maxPulseRadius: 10,
                  period: Duration(milliseconds: 3000),
                  color: ThreatLensColors.severitySafe,
                ),
              ),
              const SizedBox(height: 8),
              _buildInfoRow(
                icon: Icons.terminal_rounded,
                label: 'Workspace Suite',
                value: 'SecOps v1.0.0',
              ),
              const SizedBox(height: 24),

              // Actions Footer
              Row(
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  OutlinedButton.icon(
                    key: const Key('profile_dialog_sign_out_button'),
                    onPressed: () {
                      Navigator.of(context).pop();
                      authProvider.logout();
                    },
                    icon: const Icon(Icons.logout_rounded, size: 16, color: ThreatLensColors.severityHigh),
                    label: Text(
                      'Sign Out',
                      style: ThreatLensTypography.bodyMedium.copyWith(
                        color: ThreatLensColors.severityHigh,
                        fontWeight: FontWeight.w600,
                        fontSize: 12.5,
                      ),
                    ),
                    style: OutlinedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                      side: BorderSide(
                        color: ThreatLensColors.severityHigh.withValues(alpha: 0.35),
                      ),
                    ),
                  ),
                  ElevatedButton(
                    key: const Key('profile_dialog_done_button'),
                    onPressed: () => Navigator.of(context).pop(),
                    style: ElevatedButton.styleFrom(
                      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 10),
                    ),
                    child: const Text('Done'),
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
