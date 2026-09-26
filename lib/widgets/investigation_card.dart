import 'package:flutter/material.dart';
import 'package:intl/intl.dart';
import '../models/investigation_model.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';
import 'severity_badge.dart';

class InvestigationCard extends StatelessWidget {
  final InvestigationModel investigation;
  final VoidCallback? onTap;

  const InvestigationCard({
    super.key,
    required this.investigation,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final formattedDate = DateFormat('dd MMM yyyy • HH:mm').format(investigation.createdAt);
    final scoreColor = ThreatLensColors.getSeverityColor(investigation.severity);
    final scoreBg = ThreatLensColors.getSeverityBg(investigation.severity);

    return GlassCard(
      onTap: onTap,
      padding: const EdgeInsets.all(18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  Text(
                    investigation.id,
                    style: ThreatLensTypography.monoSmall.copyWith(
                      color: ThreatLensColors.primaryGold,
                      fontWeight: FontWeight.w700,
                      fontSize: 12,
                    ),
                  ),
                  const SizedBox(width: 10),
                  SeverityBadge(severity: investigation.severity, isCompact: true),
                ],
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
                decoration: BoxDecoration(
                  color: scoreBg,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: scoreColor.withValues(alpha: 0.3)),
                ),
                child: Text(
                  '${investigation.threatScore} / 100',
                  style: ThreatLensTypography.monoSmall.copyWith(
                    color: scoreColor,
                    fontWeight: FontWeight.w800,
                    fontSize: 11,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Text(
            investigation.title,
            style: ThreatLensTypography.titleMedium.copyWith(
              fontWeight: FontWeight.w700,
              fontSize: 14.5,
              color: ThreatLensColors.deepNavy,
            ),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
          ),
          if (investigation.summary != null && investigation.summary!.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(
              investigation.summary!,
              style: ThreatLensTypography.bodySmall.copyWith(
                fontSize: 12,
                color: ThreatLensColors.textSecondary,
              ),
              maxLines: 2,
              overflow: TextOverflow.ellipsis,
            ),
          ],
          const SizedBox(height: 12),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
                    decoration: BoxDecoration(
                      color: ThreatLensColors.surfaceElevated,
                      borderRadius: BorderRadius.circular(5),
                    ),
                    child: Row(
                      children: [
                        const Icon(Icons.attach_file_rounded, size: 13, color: ThreatLensColors.textMuted),
                        const SizedBox(width: 4),
                        Text(
                          '${investigation.evidenceCount} Artifacts',
                          style: ThreatLensTypography.bodySmall.copyWith(fontSize: 10.5),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 8),
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
                    decoration: BoxDecoration(
                      color: ThreatLensColors.surfaceElevated,
                      borderRadius: BorderRadius.circular(5),
                    ),
                    child: Row(
                      children: [
                        const Icon(Icons.warning_amber_rounded, size: 13, color: ThreatLensColors.textMuted),
                        const SizedBox(width: 4),
                        Text(
                          '${investigation.findingsCount} Findings',
                          style: ThreatLensTypography.bodySmall.copyWith(fontSize: 10.5),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              Text(
                formattedDate,
                style: ThreatLensTypography.monoSmall.copyWith(
                  fontSize: 10,
                  color: ThreatLensColors.textMuted,
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
