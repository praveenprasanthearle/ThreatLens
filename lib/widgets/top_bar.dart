import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:intl/intl.dart';
import 'package:provider/provider.dart';
import '../providers/auth_provider.dart';
import '../providers/navigation_provider.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'profile_details_dialog.dart';
import 'security_alerts_dialog.dart';

class TopBar extends StatefulWidget implements PreferredSizeWidget {
  final ValueChanged<String>? onSearch;

  const TopBar({super.key, this.onSearch});

  @override
  Size get preferredSize => const Size.fromHeight(64);

  @override
  State<TopBar> createState() => _TopBarState();
}

class _TopBarState extends State<TopBar> {
  final FocusNode _searchFocusNode = FocusNode();
  final TextEditingController _searchController = TextEditingController();

  @override
  void dispose() {
    _searchFocusNode.dispose();
    _searchController.dispose();
    super.dispose();
  }

  void _handleSubmittedSearch(String query) {
    if (query.trim().isNotEmpty) {
      context.read<NavigationProvider>().setTab(NavigationTab.investigations);
    }
  }

  @override
  Widget build(BuildContext context) {
    final authProvider = context.watch<AuthProvider>();
    final user = authProvider.currentUser;
    final userName = user?.fullName ?? 'Praveen';
    final now = DateTime.now().toUtc();
    final formattedDate = DateFormat('EEE, d MMM yyyy • HH:mm').format(now);

    return Focus(
      autofocus: false,
      onKeyEvent: (node, event) {
        if (event is KeyDownEvent &&
            event.logicalKey == LogicalKeyboardKey.keyK &&
            HardwareKeyboard.instance.isControlPressed) {
          _searchFocusNode.requestFocus();
          return KeyEventResult.handled;
        }
        return KeyEventResult.ignored;
      },
      child: ClipRect(
        child: BackdropFilter(
          filter: ui.ImageFilter.blur(sigmaX: 12.0, sigmaY: 12.0),
          child: Container(
            height: 64,
            padding: const EdgeInsets.symmetric(horizontal: 24),
            decoration: BoxDecoration(
              color: ThreatLensColors.surfaceGlassStrong,
              border: const Border(
                bottom: BorderSide(color: ThreatLensColors.border, width: 1),
              ),
            ),
            child: Row(
              children: [
                // Global Search Pill
                Expanded(
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(maxWidth: 420),
                    child: Container(
                      height: 38,
                      padding: const EdgeInsets.symmetric(horizontal: 14),
                      decoration: BoxDecoration(
                        color: Colors.white,
                        borderRadius: BorderRadius.circular(20),
                        border: Border.all(color: ThreatLensColors.border),
                        boxShadow: [
                          BoxShadow(
                            color: Colors.black.withValues(alpha: 0.02),
                            blurRadius: 4,
                            offset: const Offset(0, 1),
                          ),
                        ],
                      ),
                      child: Row(
                        children: [
                          const Icon(
                            Icons.search_rounded,
                            size: 18,
                            color: ThreatLensColors.textMuted,
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: TextField(
                              controller: _searchController,
                              focusNode: _searchFocusNode,
                              onChanged: widget.onSearch,
                              onSubmitted: _handleSubmittedSearch,
                              style: ThreatLensTypography.bodyMedium.copyWith(
                                color: ThreatLensColors.textPrimary,
                              ),
                              decoration: InputDecoration(
                                hintText: 'Search emails, domains, hashes, IPs...',
                                hintStyle: ThreatLensTypography.bodyMedium.copyWith(
                                  color: ThreatLensColors.textSubtle,
                                  fontSize: 13,
                                ),
                                border: InputBorder.none,
                                enabledBorder: InputBorder.none,
                                focusedBorder: InputBorder.none,
                                isDense: true,
                                contentPadding: EdgeInsets.zero,
                                filled: false,
                              ),
                            ),
                          ),
                          // Keyboard shortcut badge
                          InkWell(
                            onTap: () => _searchFocusNode.requestFocus(),
                            borderRadius: BorderRadius.circular(4),
                            child: Container(
                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                              decoration: BoxDecoration(
                                color: ThreatLensColors.surfaceElevated,
                                borderRadius: BorderRadius.circular(4),
                                border: Border.all(color: ThreatLensColors.border),
                              ),
                              child: Text(
                                'Ctrl + K',
                                style: ThreatLensTypography.monoSmall.copyWith(
                                  fontSize: 10,
                                  fontWeight: FontWeight.w600,
                                  color: ThreatLensColors.textMuted,
                                ),
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),

                const SizedBox(width: 16),

                // System Status Pill
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                  decoration: BoxDecoration(
                    color: ThreatLensColors.severitySafeBg,
                    borderRadius: BorderRadius.circular(20),
                    border: Border.all(color: ThreatLensColors.severitySafeBorder),
                  ),
                  child: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Container(
                        width: 7,
                        height: 7,
                        decoration: const BoxDecoration(
                          color: ThreatLensColors.severitySafe,
                          shape: BoxShape.circle,
                        ),
                      ),
                      const SizedBox(width: 6),
                      Text(
                        'Radar Active',
                        style: ThreatLensTypography.bodySmall.copyWith(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: ThreatLensColors.severitySafe,
                        ),
                      ),
                    ],
                  ),
                ),

                const SizedBox(width: 14),

                // Live UTC Date/Time
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const Icon(
                      Icons.schedule_rounded,
                      size: 15,
                      color: ThreatLensColors.textMuted,
                    ),
                    const SizedBox(width: 6),
                    Text(
                      '$formattedDate UTC',
                      style: ThreatLensTypography.monoSmall.copyWith(
                        fontSize: 11,
                        color: ThreatLensColors.textMuted,
                      ),
                    ),
                  ],
                ),

                const SizedBox(width: 14),

                // Notifications
                IconButton(
                  icon: Stack(
                    clipBehavior: Clip.none,
                    children: [
                      const Icon(
                        Icons.notifications_none_rounded,
                        size: 20,
                        color: ThreatLensColors.textSecondary,
                      ),
                      Positioned(
                        top: 1,
                        right: 1,
                        child: Container(
                          width: 7,
                          height: 7,
                          decoration: const BoxDecoration(
                            color: ThreatLensColors.primaryGold,
                            shape: BoxShape.circle,
                          ),
                        ),
                      ),
                    ],
                  ),
                  tooltip: 'Security Alerts & Notifications',
                  onPressed: () => SecurityAlertsDialog.show(context),
                ),

                const SizedBox(width: 8),

                // Analyst Avatar & Name (Clickable to open profile details)
                InkWell(
                  onTap: () {
                    showDialog(
                      context: context,
                      builder: (_) => const ProfileDetailsDialog(),
                    );
                  },
                  borderRadius: BorderRadius.circular(20),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Container(
                          width: 34,
                          height: 34,
                          decoration: BoxDecoration(
                            color: ThreatLensColors.goldSubtleBg,
                            shape: BoxShape.circle,
                            border: Border.all(
                              color: ThreatLensColors.primaryGold.withValues(alpha: 0.5),
                              width: 1.2,
                            ),
                          ),
                          child: Center(
                            child: Text(
                              userName.isNotEmpty ? userName.substring(0, 1).toUpperCase() : 'P',
                              style: ThreatLensTypography.titleMedium.copyWith(
                                fontSize: 13,
                                fontWeight: FontWeight.w700,
                                color: ThreatLensColors.primaryGold,
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 10),
                        Column(
                          mainAxisAlignment: MainAxisAlignment.center,
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              userName,
                              style: ThreatLensTypography.titleMedium.copyWith(
                                fontSize: 13,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                            Text(
                              'SOC Forensics Lead',
                              style: ThreatLensTypography.bodySmall.copyWith(
                                fontSize: 10,
                                color: ThreatLensColors.textMuted,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(width: 4),
                        const Icon(
                          Icons.arrow_drop_down_rounded,
                          size: 18,
                          color: ThreatLensColors.textMuted,
                        ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
