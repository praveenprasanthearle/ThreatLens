import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../providers/auth_provider.dart';
import '../providers/navigation_provider.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/ambient_background.dart';
import '../widgets/pulsing_status_dot.dart';
import '../widgets/responsive_layout.dart';
import '../widgets/top_bar.dart';
import 'dashboard_screen.dart';
import 'investigations_screen.dart';
import 'scanner_screen.dart';
import 'threat_intel_screen.dart';
import 'reports_screen.dart';
import 'settings_screen.dart';
import 'new_investigation_dialog.dart';
import '../widgets/profile_details_dialog.dart';

class MainShell extends StatelessWidget {
  const MainShell({super.key});

  Widget _buildActiveTab(NavigationTab tab) {
    switch (tab) {
      case NavigationTab.dashboard:
        return const DashboardScreen();
      case NavigationTab.investigations:
        return const InvestigationsScreen();
      case NavigationTab.scanner:
        return const ScannerScreen();
      case NavigationTab.threatIntel:
        return const ThreatIntelScreen();
      case NavigationTab.reports:
        return const ReportsScreen();
      case NavigationTab.settings:
        return const SettingsScreen();
    }
  }

  @override
  Widget build(BuildContext context) {
    final navProvider = context.watch<NavigationProvider>();
    final isDesktop = ResponsiveLayout.isDesktop(context) || ResponsiveLayout.isTablet(context);

    if (isDesktop) {
      return Scaffold(
        backgroundColor: ThreatLensColors.background,
        body: AmbientBackground(
          child: Row(
            children: [
              // Frosted Glass Desktop Sidebar
              const _DesktopSidebar(),
              // Main Workspace View with TopBar
              Expanded(
                child: Column(
                  children: [
                    const TopBar(),
                    Expanded(
                      child: _buildActiveTab(navProvider.currentTab),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      );
    }

    // Mobile Bottom Nav Layout
    return Scaffold(
      backgroundColor: ThreatLensColors.background,
      appBar: AppBar(
        title: Row(
          children: [
            Container(
              padding: const EdgeInsets.all(6),
              decoration: BoxDecoration(
                color: ThreatLensColors.surfaceCard,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: ThreatLensColors.primaryGold, width: 1.2),
              ),
              child: const Icon(Icons.shield_rounded, color: ThreatLensColors.primaryGold, size: 18),
            ),
            const SizedBox(width: 10),
            Text(
              'THREATLENS',
              style: ThreatLensTypography.titleMedium.copyWith(
                fontWeight: FontWeight.w700,
                letterSpacing: 0.5,
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            icon: const Icon(Icons.add_moderator_rounded, color: ThreatLensColors.primaryGold),
            onPressed: () {
              showDialog(
                context: context,
                builder: (_) => const NewInvestigationDialog(),
              );
            },
          ),
        ],
      ),
      body: AmbientBackground(
        child: _buildActiveTab(navProvider.currentTab),
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tabToIndex(navProvider.currentTab),
        onDestinationSelected: (idx) {
          navProvider.setTab(_indexToTab(idx));
        },
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.dashboard_outlined),
            selectedIcon: Icon(Icons.dashboard_rounded),
            label: 'Dashboard',
          ),
          NavigationDestination(
            icon: Icon(Icons.folder_outlined),
            selectedIcon: Icon(Icons.folder_rounded),
            label: 'Cases',
          ),
          NavigationDestination(
            icon: Icon(Icons.radar_outlined),
            selectedIcon: Icon(Icons.radar_rounded),
            label: 'Scanner',
          ),
          NavigationDestination(
            icon: Icon(Icons.hub_outlined),
            selectedIcon: Icon(Icons.hub_rounded),
            label: 'Intel',
          ),
          NavigationDestination(
            icon: Icon(Icons.description_outlined),
            selectedIcon: Icon(Icons.description_rounded),
            label: 'Reports',
          ),
          NavigationDestination(
            icon: Icon(Icons.tune_outlined),
            selectedIcon: Icon(Icons.tune_rounded),
            label: 'Settings',
          ),
        ],
      ),
    );
  }

  int _tabToIndex(NavigationTab tab) {
    switch (tab) {
      case NavigationTab.dashboard:
        return 0;
      case NavigationTab.investigations:
        return 1;
      case NavigationTab.scanner:
        return 2;
      case NavigationTab.threatIntel:
        return 3;
      case NavigationTab.reports:
        return 4;
      case NavigationTab.settings:
        return 5;
    }
  }

  NavigationTab _indexToTab(int idx) {
    switch (idx) {
      case 0:
        return NavigationTab.dashboard;
      case 1:
        return NavigationTab.investigations;
      case 2:
        return NavigationTab.scanner;
      case 3:
        return NavigationTab.threatIntel;
      case 4:
        return NavigationTab.reports;
      case 5:
      default:
        return NavigationTab.settings;
    }
  }
}

class _DesktopSidebar extends StatelessWidget {
  const _DesktopSidebar();

  @override
  Widget build(BuildContext context) {
    return ClipRect(
      child: BackdropFilter(
        filter: ui.ImageFilter.blur(sigmaX: 16.0, sigmaY: 16.0),
        child: Container(
          width: 260,
          decoration: BoxDecoration(
            color: ThreatLensColors.surfaceGlassStrong,
            border: const Border(
              right: BorderSide(color: ThreatLensColors.border, width: 1),
            ),
            boxShadow: [
              BoxShadow(
                color: const Color(0xFF0F172A).withValues(alpha: 0.03),
                blurRadius: 16,
                offset: const Offset(4, 0),
              ),
            ],
          ),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              // ThreatLens Brand Header
              Row(
                children: [
                  Container(
                    width: 38,
                    height: 38,
                    decoration: BoxDecoration(
                      color: Colors.white,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(
                        color: ThreatLensColors.primaryGold.withValues(alpha: 0.6),
                        width: 1.2,
                      ),
                      boxShadow: [
                        BoxShadow(
                          color: ThreatLensColors.primaryGold.withValues(alpha: 0.15),
                          blurRadius: 10,
                          offset: const Offset(0, 2),
                        ),
                      ],
                    ),
                    child: const Center(
                      child: Icon(Icons.shield_rounded, color: ThreatLensColors.primaryGold, size: 20),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'THREATLENS',
                          style: ThreatLensTypography.titleMedium.copyWith(
                            letterSpacing: 0.8,
                            fontWeight: FontWeight.w800,
                            color: ThreatLensColors.deepNavy,
                            fontSize: 15,
                          ),
                        ),
                        Text(
                          'SOC FORENSIC SUITE',
                          style: ThreatLensTypography.bodySmall.copyWith(
                            fontSize: 9.5,
                            letterSpacing: 0.8,
                            fontWeight: FontWeight.w600,
                            color: ThreatLensColors.primaryGold,
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 28),

              // Navigation Section Header
              Text(
                'WORKSPACE NAVIGATION',
                style: ThreatLensTypography.bodySmall.copyWith(
                  fontSize: 10,
                  letterSpacing: 0.8,
                  fontWeight: FontWeight.w700,
                  color: ThreatLensColors.textMuted,
                ),
              ),
              const SizedBox(height: 10),

              // Nav Items
              const _SidebarNavItem(
                tab: NavigationTab.dashboard,
                label: 'SOC Dashboard',
                icon: Icons.dashboard_rounded,
              ),
              const SizedBox(height: 4),
              const _SidebarNavItem(
                tab: NavigationTab.investigations,
                label: 'Investigations',
                icon: Icons.folder_shared_rounded,
              ),
              const SizedBox(height: 4),
              const _SidebarNavItem(
                tab: NavigationTab.scanner,
                label: 'Threat Scanner',
                icon: Icons.radar_rounded,
              ),
              const SizedBox(height: 4),
              const _SidebarNavItem(
                tab: NavigationTab.threatIntel,
                label: 'Threat Intelligence',
                icon: Icons.hub_outlined,
              ),
              const SizedBox(height: 4),
              const _SidebarNavItem(
                tab: NavigationTab.reports,
                label: 'Forensic Reports',
                icon: Icons.picture_as_pdf_outlined,
              ),
              const SizedBox(height: 4),
              const _SidebarNavItem(
                tab: NavigationTab.settings,
                label: 'System & Privacy',
                icon: Icons.tune_rounded,
              ),

              const Spacer(),

              // Bottom Analyst Profile Bar
              const _ProfileBar(),
              const SizedBox(height: 8),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: ThreatLensColors.surfaceElevated,
                  borderRadius: BorderRadius.circular(6),
                ),
                child: Text(
                  'SecOps Workspace • v1.0.0',
                  style: ThreatLensTypography.monoSmall.copyWith(
                    fontSize: 9.5,
                    color: ThreatLensColors.textMuted,
                  ),
                  textAlign: TextAlign.center,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _SidebarNavItem extends StatefulWidget {
  final NavigationTab tab;
  final String label;
  final IconData icon;

  const _SidebarNavItem({
    required this.tab,
    required this.label,
    required this.icon,
  });

  @override
  State<_SidebarNavItem> createState() => _SidebarNavItemState();
}

class _SidebarNavItemState extends State<_SidebarNavItem> {
  bool _isHovered = false;

  @override
  Widget build(BuildContext context) {
    final navProvider = context.watch<NavigationProvider>();
    final isSelected = navProvider.currentTab == widget.tab;

    Color backgroundColor;
    Color borderColor;

    if (isSelected) {
      backgroundColor = ThreatLensColors.goldSubtleBg;
      borderColor = ThreatLensColors.goldSubtleBorder;
    } else if (_isHovered) {
      backgroundColor = Colors.white.withValues(alpha: 0.65);
      borderColor = ThreatLensColors.primaryGold.withValues(alpha: 0.18);
    } else {
      backgroundColor = Colors.transparent;
      borderColor = Colors.transparent;
    }

    return Material(
      color: Colors.transparent,
      child: InkWell(
        onTap: () => navProvider.setTab(widget.tab),
        onHover: (hovered) {
          if (_isHovered != hovered) {
            setState(() => _isHovered = hovered);
          }
        },
        borderRadius: BorderRadius.circular(10),
        splashColor: ThreatLensColors.primaryGold.withValues(alpha: 0.08),
        highlightColor: Colors.transparent,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 200),
          curve: Curves.easeOutCubic,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 11),
          decoration: BoxDecoration(
            color: backgroundColor,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: borderColor,
              width: 1,
            ),
          ),
          child: Row(
            children: [
              Icon(
                widget.icon,
                size: 19,
                color: isSelected
                    ? ThreatLensColors.primaryGold
                    : (_isHovered ? ThreatLensColors.deepNavy : ThreatLensColors.textMuted),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  widget.label,
                  style: ThreatLensTypography.titleMedium.copyWith(
                    fontSize: 13,
                    fontWeight: isSelected ? FontWeight.w700 : FontWeight.w500,
                    color: isSelected
                        ? ThreatLensColors.deepNavy
                        : (_isHovered ? ThreatLensColors.deepNavy : ThreatLensColors.textSecondary),
                  ),
                ),
              ),
              if (isSelected)
                Container(
                  width: 5,
                  height: 5,
                  decoration: const BoxDecoration(
                    color: ThreatLensColors.primaryGold,
                    shape: BoxShape.circle,
                  ),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

class _ProfileBar extends StatefulWidget {
  const _ProfileBar();

  @override
  State<_ProfileBar> createState() => _ProfileBarState();
}

class _ProfileBarState extends State<_ProfileBar> {
  bool _isHovered = false;

  void _openProfileDialog(BuildContext context) {
    showDialog(
      context: context,
      barrierDismissible: true,
      builder: (context) => const ProfileDetailsDialog(),
    );
  }

  @override
  Widget build(BuildContext context) {
    final authProvider = context.watch<AuthProvider>();
    final user = authProvider.currentUser;
    final hasUser = user != null && user.fullName.isNotEmpty;
    final displayName = hasUser ? user.fullName : 'SOC Analyst';
    final subtitle = hasUser ? 'SOC Analyst • Security Operations' : 'Security Operations';
    final initial = displayName.isNotEmpty ? displayName.substring(0, 1).toUpperCase() : 'S';

    return Material(
      color: Colors.transparent,
      child: InkWell(
        key: const Key('sidebar_profile_bar'),
        onTap: () => _openProfileDialog(context),
        onHover: (hovered) {
          if (_isHovered != hovered) {
            setState(() => _isHovered = hovered);
          }
        },
        borderRadius: BorderRadius.circular(14),
        mouseCursor: SystemMouseCursors.click,
        splashColor: ThreatLensColors.primaryGold.withValues(alpha: 0.08),
        highlightColor: Colors.transparent,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          curve: Curves.easeOutCubic,
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
          decoration: BoxDecoration(
            color: _isHovered ? Colors.white.withValues(alpha: 0.95) : Colors.white.withValues(alpha: 0.82),
            borderRadius: BorderRadius.circular(14),
            border: Border.all(
              color: _isHovered ? ThreatLensColors.primaryGold.withValues(alpha: 0.4) : ThreatLensColors.border,
              width: 1,
            ),
            boxShadow: [
              BoxShadow(
                color: _isHovered
                    ? ThreatLensColors.primaryGold.withValues(alpha: 0.09)
                    : Colors.black.withValues(alpha: 0.02),
                blurRadius: _isHovered ? 12 : 8,
                offset: const Offset(0, 2),
              ),
            ],
          ),
          child: Row(
            children: [
              Container(
                width: 36,
                height: 36,
                decoration: BoxDecoration(
                  color: ThreatLensColors.goldSubtleBg,
                  shape: BoxShape.circle,
                  border: Border.all(color: ThreatLensColors.primaryGold.withValues(alpha: 0.45)),
                ),
                child: Center(
                  child: Text(
                    initial,
                    style: ThreatLensTypography.titleMedium.copyWith(
                      color: ThreatLensColors.primaryGold,
                      fontWeight: FontWeight.bold,
                      fontSize: 14,
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Text(
                      displayName,
                      style: ThreatLensTypography.titleMedium.copyWith(
                        fontSize: 12.5,
                        fontWeight: FontWeight.w700,
                        color: ThreatLensColors.deepNavy,
                      ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    const SizedBox(height: 2),
                    Row(
                      children: [
                        const PulsingStatusDot(
                          size: 5,
                          maxPulseRadius: 10,
                          period: Duration(milliseconds: 3500),
                          color: ThreatLensColors.severitySafe,
                        ),
                        const SizedBox(width: 5),
                        Expanded(
                          child: Text(
                            subtitle,
                            style: ThreatLensTypography.bodySmall.copyWith(
                              fontSize: 10,
                              color: ThreatLensColors.textMuted,
                              fontWeight: FontWeight.w500,
                            ),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 6),
              Icon(
                Icons.chevron_right_rounded,
                size: 19,
                color: _isHovered ? ThreatLensColors.primaryGold : ThreatLensColors.textMuted,
              ),
            ],
          ),
        ),
      ),
    );
  }
}


