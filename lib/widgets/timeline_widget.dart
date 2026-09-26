import 'package:flutter/material.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';

class TimelineEventItem {
  final String timestamp;
  final String title;
  final String description;
  final IconData icon;
  final bool isCompleted;

  const TimelineEventItem({
    required this.timestamp,
    required this.title,
    required this.description,
    required this.icon,
    this.isCompleted = true,
  });
}

class TimelineWidget extends StatelessWidget {
  final List<TimelineEventItem> events;

  const TimelineWidget({
    super.key,
    required this.events,
  });

  @override
  Widget build(BuildContext context) {
    return GlassCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                'FORENSIC AUDIT TIMELINE',
                style: ThreatLensTypography.monoSmall.copyWith(
                  fontWeight: FontWeight.w700,
                  letterSpacing: 1.1,
                  color: ThreatLensColors.textMuted,
                ),
              ),
              const Icon(Icons.history_toggle_off_rounded, size: 16, color: ThreatLensColors.textMuted),
            ],
          ),
          const SizedBox(height: 16),
          ListView.builder(
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            itemCount: events.length,
            itemBuilder: (context, index) {
              final item = events[index];
              final isLast = index == events.length - 1;

              return IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    // Timestamp
                    SizedBox(
                      width: 70,
                      child: Text(
                        item.timestamp,
                        style: ThreatLensTypography.monoSmall.copyWith(
                          fontSize: 10,
                          color: ThreatLensColors.textMuted,
                        ),
                      ),
                    ),
                    // Line & Indicator
                    Column(
                      children: [
                        Container(
                          width: 10,
                          height: 10,
                          decoration: BoxDecoration(
                            shape: BoxShape.circle,
                            color: item.isCompleted
                                ? ThreatLensColors.primaryGold
                                : ThreatLensColors.surfaceCanvas,
                            border: Border.all(
                              color: ThreatLensColors.primaryGold,
                              width: 2,
                            ),
                          ),
                        ),
                        if (!isLast)
                          Expanded(
                            child: Container(
                              width: 2,
                              color: ThreatLensColors.border,
                              margin: const EdgeInsets.symmetric(vertical: 4),
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(width: 14),
                    // Details
                    Expanded(
                      child: Padding(
                        padding: EdgeInsets.only(bottom: isLast ? 0 : 16),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              item.title,
                              style: ThreatLensTypography.titleMedium.copyWith(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              item.description,
                              style: ThreatLensTypography.bodySmall,
                            ),
                          ],
                        ),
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
}
