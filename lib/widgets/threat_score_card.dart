import 'package:flutter/material.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';
import 'severity_badge.dart';

class ThreatScoreGauge extends StatelessWidget {
  final int score;
  final String severity;
  final double size;

  const ThreatScoreGauge({
    super.key,
    required this.score,
    required this.severity,
    this.size = 90,
  });

  @override
  Widget build(BuildContext context) {
    final color = ThreatLensColors.getSeverityColor(severity);
    final strokeWidth = (size / 11).clamp(4.0, 8.0);
    final fontSize = (size * 0.26).clamp(13.0, 26.0);

    return SizedBox(
      width: size,
      height: size,
      child: Stack(
        alignment: Alignment.center,
        children: [
          CircularProgressIndicator(
            value: (score / 100).clamp(0.0, 1.0),
            strokeWidth: strokeWidth,
            backgroundColor: ThreatLensColors.surfaceElevated,
            valueColor: AlwaysStoppedAnimation<Color>(color),
            strokeCap: StrokeCap.round,
          ),
          Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Text(
                '$score',
                style: ThreatLensTypography.scoreDisplay.copyWith(
                  fontSize: fontSize,
                  color: color,
                ),
              ),
              Text(
                '/ 100',
                style: ThreatLensTypography.monoSmall.copyWith(
                  fontSize: (fontSize * 0.42).clamp(8.0, 11.0),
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

class ThreatScoreCard extends StatelessWidget {
  final int threatScore;
  final String severity;
  final double confidence;
  final String? classification;

  const ThreatScoreCard({
    super.key,
    required this.threatScore,
    required this.severity,
    required this.confidence,
    this.classification,
  });

  @override
  Widget build(BuildContext context) {
    final color = ThreatLensColors.getSeverityColor(severity);

    return GlassCard(
      borderColor: color.withValues(alpha: 0.3),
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
                    'THREAT EVALUATION',
                    style: ThreatLensTypography.monoSmall.copyWith(
                      letterSpacing: 1.1,
                      fontWeight: FontWeight.w700,
                      color: ThreatLensColors.textMuted,
                    ),
                  ),
                  const SizedBox(height: 4),
                  if (classification != null && classification != 'PENDING')
                    Text(
                      classification!,
                      style: ThreatLensTypography.titleLarge.copyWith(
                        color: ThreatLensColors.textPrimary,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                ],
              ),
              SeverityBadge(severity: severity),
            ],
          ),
          const SizedBox(height: 20),
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              // Circular score gauge
              Column(
                children: [
                  ThreatScoreGauge(
                    score: threatScore,
                    severity: severity,
                    size: 90,
                  ),
                  const SizedBox(height: 8),
                  Text(
                    'RISK SCORE',
                    style: ThreatLensTypography.monoSmall.copyWith(
                      fontSize: 9,
                      letterSpacing: 1.1,
                      fontWeight: FontWeight.bold,
                      color: ThreatLensColors.textMuted,
                    ),
                  ),
                ],
              ),
              const SizedBox(width: 24),
              // Confidence & scoring explanation
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'DETECTION CONFIDENCE',
                      style: ThreatLensTypography.monoSmall.copyWith(
                        fontSize: 10,
                        letterSpacing: 1,
                        color: ThreatLensColors.textMuted,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Row(
                      children: [
                        Expanded(
                          child: ClipRRect(
                            borderRadius: BorderRadius.circular(4),
                            child: LinearProgressIndicator(
                              value: confidence.clamp(0.0, 1.0),
                              minHeight: 6,
                              backgroundColor: ThreatLensColors.surfaceElevated,
                              valueColor: const AlwaysStoppedAnimation<Color>(
                                ThreatLensColors.cyberCyan,
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        Text(
                          '${(confidence * 100).toInt()}%',
                          style: ThreatLensTypography.monoSmall.copyWith(
                            fontWeight: FontWeight.w700,
                            color: ThreatLensColors.cyberCyan,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),
                    Text(
                      'Score reflects cumulative deterministic risk ($severity). Confidence reflects telemetry certainty.',
                      style: ThreatLensTypography.bodySmall.copyWith(
                        fontSize: 11,
                        color: ThreatLensColors.textMuted,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
