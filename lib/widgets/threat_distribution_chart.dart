import 'package:flutter/material.dart';
import '../models/dashboard_stats_model.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';

class ThreatDistributionChart extends StatelessWidget {
  final List<ThreatDistributionModel> distribution;

  const ThreatDistributionChart({
    super.key,
    required this.distribution,
  });

  @override
  Widget build(BuildContext context) {
    final hasData = distribution.isNotEmpty && distribution.any((d) => d.count > 0);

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
                    'THREAT SEVERITY DISTRIBUTION',
                    style: ThreatLensTypography.titleMedium.copyWith(
                      fontWeight: FontWeight.w700,
                      fontSize: 13,
                      letterSpacing: 0.5,
                      color: ThreatLensColors.deepNavy,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    'Categorized risk tier breakdown',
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
                  Icons.pie_chart_outline_rounded,
                  size: 16,
                  color: ThreatLensColors.textMuted,
                ),
              ),
            ],
          ),
          const SizedBox(height: 18),

          if (!hasData) ...[
            Container(
              height: 110,
              alignment: Alignment.center,
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  const Icon(Icons.verified_outlined, size: 28, color: ThreatLensColors.severitySafe),
                  const SizedBox(height: 8),
                  Text(
                    'No Threat Indicators Active',
                    style: ThreatLensTypography.titleMedium.copyWith(fontSize: 13),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    'All ingested emails verified clean or pending telemetry.',
                    style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11),
                  ),
                ],
              ),
            ),
          ] else ...[
            // Stacked multi-tier progress bar
            ClipRRect(
              borderRadius: BorderRadius.circular(8),
              child: Container(
                height: 14,
                decoration: BoxDecoration(
                  color: ThreatLensColors.surfaceElevated,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Row(
                  children: distribution.map((item) {
                    final color = ThreatLensColors.getSeverityColor(item.category);
                    final flex = (item.percentage * 10).toInt();
                    if (flex <= 0) return const SizedBox.shrink();
                    return Expanded(
                      flex: flex,
                      child: Container(
                        color: color,
                        margin: const EdgeInsets.symmetric(horizontal: 0.5),
                      ),
                    );
                  }).toList(),
                ),
              ),
            ),
            const SizedBox(height: 16),
            // Legend items with counts and percentages
            Wrap(
              spacing: 14,
              runSpacing: 10,
              children: distribution.map((item) {
                final color = ThreatLensColors.getSeverityColor(item.category);
                return Container(
                  padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 5),
                  decoration: BoxDecoration(
                    color: Colors.white,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: ThreatLensColors.border),
                  ),
                  child: Row(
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
                        item.category,
                        style: ThreatLensTypography.bodySmall.copyWith(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: ThreatLensColors.textSecondary,
                        ),
                      ),
                      const SizedBox(width: 5),
                      Text(
                        '${item.count}',
                        style: ThreatLensTypography.monoSmall.copyWith(
                          fontSize: 11,
                          fontWeight: FontWeight.bold,
                          color: ThreatLensColors.deepNavy,
                        ),
                      ),
                      const SizedBox(width: 3),
                      Text(
                        '(${item.percentage.toStringAsFixed(0)}%)',
                        style: ThreatLensTypography.monoSmall.copyWith(
                          fontSize: 10,
                          color: ThreatLensColors.textMuted,
                        ),
                      ),
                    ],
                  ),
                );
              }).toList(),
            ),
          ],
        ],
      ),
    );
  }
}
