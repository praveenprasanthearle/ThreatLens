import 'package:flutter/material.dart';
import '../models/dashboard_stats_model.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';

class ThreatActivityChart extends StatefulWidget {
  final List<ThreatActivityModel> activity;

  const ThreatActivityChart({
    super.key,
    required this.activity,
  });

  @override
  State<ThreatActivityChart> createState() => _ThreatActivityChartState();
}

class _ThreatActivityChartState extends State<ThreatActivityChart>
    with SingleTickerProviderStateMixin {
  late AnimationController _controller;
  late Animation<double> _animation;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1000),
    );

    _animation = CurvedAnimation(
      parent: _controller,
      curve: Curves.easeOutCubic,
    );

    _controller.forward();
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final disableAnimations = MediaQuery.maybeOf(context)?.disableAnimations ?? false;
    final activity = widget.activity;
    if (activity.isEmpty) {
      return GlassCard(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'WEEKLY SCAN ACTIVITY',
                      style: ThreatLensTypography.titleMedium.copyWith(
                        fontWeight: FontWeight.w700,
                        fontSize: 13,
                        color: ThreatLensColors.deepNavy,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      'Telemetry & Incident Activity',
                      style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11),
                    ),
                  ],
                ),
                Container(
                  padding: const EdgeInsets.all(6),
                  decoration: BoxDecoration(
                    color: ThreatLensColors.surfaceElevated,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: const Icon(
                    Icons.analytics_outlined,
                    size: 16,
                    color: ThreatLensColors.textMuted,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 20),
            Container(
              height: 120,
              alignment: Alignment.center,
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  const Icon(Icons.show_chart_rounded, size: 28, color: ThreatLensColors.textSubtle),
                  const SizedBox(height: 8),
                  Text(
                    'No Weekly Telemetry Recorded',
                    style: ThreatLensTypography.titleMedium.copyWith(fontSize: 13),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    'Scan events will populate daily trend bars automatically.',
                    style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11),
                  ),
                ],
              ),
            ),
          ],
        ),
      );
    }

    // Find the maximum value to scale the bars
    int maxVal = 5;
    for (var point in activity) {
      final total = point.threatsCount + point.cleanCount;
      if (total > maxVal) {
        maxVal = total;
      }
    }

    return GlassCard(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'WEEKLY SCAN ACTIVITY',
                    style: ThreatLensTypography.titleMedium.copyWith(
                      fontWeight: FontWeight.w700,
                      fontSize: 13,
                      letterSpacing: 0.5,
                      color: ThreatLensColors.deepNavy,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    'Telemetry & Incident Activity',
                    style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11),
                  ),
                ],
              ),
              Container(
                padding: const EdgeInsets.all(6),
                decoration: BoxDecoration(
                  color: ThreatLensColors.surfaceElevated,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: const Icon(
                  Icons.analytics_outlined,
                  size: 16,
                  color: ThreatLensColors.textMuted,
                ),
              ),
            ],
          ),
          const SizedBox(height: 18),
          // Chart Layout with initial left-to-right entrance draw
          disableAnimations
              ? SizedBox(
                  height: 130,
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.spaceAround,
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: activity.map((point) {
                      final total = point.threatsCount + point.cleanCount;
                      final totalHeightPct = total == 0 ? 0.06 : (total / maxVal).clamp(0.06, 1.0);

                      return Expanded(
                        child: Column(
                          mainAxisAlignment: MainAxisAlignment.end,
                          children: [
                            // Hover value indicator
                            Text(
                              '$total',
                              style: ThreatLensTypography.monoSmall.copyWith(
                                fontSize: 9.5,
                                fontWeight: FontWeight.w700,
                                color: point.threatsCount > 0
                                    ? ThreatLensColors.severityHigh
                                    : (total > 0 ? ThreatLensColors.severitySafe : ThreatLensColors.textSubtle),
                              ),
                            ),
                            const SizedBox(height: 4),
                            // Bar Column
                            Expanded(
                              child: LayoutBuilder(
                                builder: (context, constraints) {
                                  final maxBarHeight = constraints.maxHeight;
                                  final activeBarHeight = maxBarHeight * totalHeightPct;

                                  return Center(
                                    child: Container(
                                      width: 14,
                                      height: maxBarHeight,
                                      alignment: Alignment.bottomCenter,
                                      decoration: BoxDecoration(
                                        color: ThreatLensColors.surfaceElevated,
                                        borderRadius: BorderRadius.circular(6),
                                        border: Border.all(
                                          color: ThreatLensColors.border,
                                          width: 1,
                                        ),
                                      ),
                                      child: total == 0
                                          ? Container(
                                              height: 3,
                                              width: 14,
                                              decoration: BoxDecoration(
                                                color: ThreatLensColors.textSubtle.withValues(alpha: 0.3),
                                                borderRadius: BorderRadius.circular(2),
                                              ),
                                            )
                                          : Container(
                                              height: activeBarHeight,
                                              width: 14,
                                              decoration: BoxDecoration(
                                                borderRadius: BorderRadius.circular(6),
                                              ),
                                              clipBehavior: Clip.antiAlias,
                                              child: Column(
                                                children: [
                                                  // Threat portion
                                                  if (point.threatsCount > 0)
                                                    Expanded(
                                                      flex: point.threatsCount,
                                                      child: Container(
                                                        color: ThreatLensColors.severityCritical,
                                                      ),
                                                    ),
                                                  // Clean portion
                                                  if (point.cleanCount > 0)
                                                    Expanded(
                                                      flex: point.cleanCount,
                                                      child: Container(
                                                        color: ThreatLensColors.severitySafe,
                                                      ),
                                                    ),
                                                ],
                                              ),
                                            ),
                                    ),
                                  );
                                },
                              ),
                            ),
                            const SizedBox(height: 6),
                            // Date label
                            Text(
                              point.date,
                              style: ThreatLensTypography.monoSmall.copyWith(
                                fontSize: 9,
                                color: ThreatLensColors.textMuted,
                              ),
                            ),
                          ],
                        ),
                      );
                    }).toList(),
                  ),
                )
              : AnimatedBuilder(
                  animation: _animation,
                  builder: (context, child) {
                    if (_controller.isCompleted) {
                      return child!;
                    }
                    return ClipRect(
                      clipper: _LeftToRightClipper(progress: _animation.value),
                      child: child,
                    );
                  },
                  child: SizedBox(
                    height: 130,
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.spaceAround,
                      crossAxisAlignment: CrossAxisAlignment.end,
                      children: activity.map((point) {
                        final total = point.threatsCount + point.cleanCount;
                        final totalHeightPct = total == 0 ? 0.06 : (total / maxVal).clamp(0.06, 1.0);

                        return Expanded(
                          child: Column(
                            mainAxisAlignment: MainAxisAlignment.end,
                            children: [
                              // Hover value indicator
                              Text(
                                '$total',
                                style: ThreatLensTypography.monoSmall.copyWith(
                                  fontSize: 9.5,
                                  fontWeight: FontWeight.w700,
                                  color: point.threatsCount > 0
                                      ? ThreatLensColors.severityHigh
                                      : (total > 0 ? ThreatLensColors.severitySafe : ThreatLensColors.textSubtle),
                                ),
                              ),
                              const SizedBox(height: 4),
                              // Bar Column
                              Expanded(
                                child: LayoutBuilder(
                                  builder: (context, constraints) {
                                    final maxBarHeight = constraints.maxHeight;
                                    final activeBarHeight = maxBarHeight * totalHeightPct;

                                    return Center(
                                      child: Container(
                                        width: 14,
                                        height: maxBarHeight,
                                        alignment: Alignment.bottomCenter,
                                        decoration: BoxDecoration(
                                          color: ThreatLensColors.surfaceElevated,
                                          borderRadius: BorderRadius.circular(6),
                                          border: Border.all(
                                            color: ThreatLensColors.border,
                                            width: 1,
                                          ),
                                        ),
                                        child: total == 0
                                            ? Container(
                                                height: 3,
                                                width: 14,
                                                decoration: BoxDecoration(
                                                  color: ThreatLensColors.textSubtle.withValues(alpha: 0.3),
                                                  borderRadius: BorderRadius.circular(2),
                                                ),
                                              )
                                            : Container(
                                                height: activeBarHeight,
                                                width: 14,
                                                decoration: BoxDecoration(
                                                  borderRadius: BorderRadius.circular(6),
                                                ),
                                                clipBehavior: Clip.antiAlias,
                                                child: Column(
                                                  children: [
                                                    // Threat portion
                                                    if (point.threatsCount > 0)
                                                      Expanded(
                                                        flex: point.threatsCount,
                                                        child: Container(
                                                          color: ThreatLensColors.severityCritical,
                                                        ),
                                                      ),
                                                    // Clean portion
                                                    if (point.cleanCount > 0)
                                                      Expanded(
                                                        flex: point.cleanCount,
                                                        child: Container(
                                                          color: ThreatLensColors.severitySafe,
                                                        ),
                                                      ),
                                                  ],
                                                ),
                                              ),
                                      ),
                                    );
                                  },
                                ),
                              ),
                              const SizedBox(height: 6),
                              // Date label
                              Text(
                                point.date,
                                style: ThreatLensTypography.monoSmall.copyWith(
                                  fontSize: 9,
                                  color: ThreatLensColors.textMuted,
                                ),
                              ),
                            ],
                          ),
                        );
                      }).toList(),
                    ),
                  ),
                ),
          const SizedBox(height: 14),
          // Chart Legend
          Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              _buildLegendItem(
                color: ThreatLensColors.severityCritical,
                label: 'Threats Detected',
              ),
              const SizedBox(width: 20),
              _buildLegendItem(
                color: ThreatLensColors.severitySafe,
                label: 'Clean Scans',
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildLegendItem({required Color color, required String label}) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 7,
          height: 7,
          decoration: BoxDecoration(
            color: color,
            shape: BoxShape.circle,
          ),
        ),
        const SizedBox(width: 6),
        Text(
          label,
          style: ThreatLensTypography.bodySmall.copyWith(
            fontSize: 10.5,
            color: ThreatLensColors.textSecondary,
          ),
        ),
      ],
    );
  }
}

class _LeftToRightClipper extends CustomClipper<Rect> {
  final double progress;

  const _LeftToRightClipper({required this.progress});

  @override
  Rect getClip(Size size) {
    return Rect.fromLTWH(0, 0, size.width * progress.clamp(0.0, 1.0), size.height);
  }

  @override
  bool shouldReclip(covariant _LeftToRightClipper oldClipper) {
    return oldClipper.progress != progress;
  }
}

