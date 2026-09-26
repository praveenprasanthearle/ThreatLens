import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';
import 'severity_badge.dart';

class FindingCard extends StatefulWidget {
  final String title;
  final String severity;
  final double confidence;
  final String explanation;
  final String evidence;
  final String source;
  final String? category;
  final int? scoreContribution;
  final List<String> relatedIndicators;

  const FindingCard({
    super.key,
    required this.title,
    required this.severity,
    required this.confidence,
    required this.explanation,
    required this.evidence,
    required this.source,
    this.category,
    this.scoreContribution,
    this.relatedIndicators = const [],
  });

  @override
  State<FindingCard> createState() => _FindingCardState();
}

class _FindingCardState extends State<FindingCard> {
  bool _isExpanded = false;

  @override
  Widget build(BuildContext context) {
    final sevUpper = widget.severity.toUpperCase();
    final isCritical = sevUpper == 'CRITICAL';
    final isHigh = sevUpper == 'HIGH';

    return GlassCard(
      padding: const EdgeInsets.all(18),
      borderColor: isCritical
          ? ThreatLensColors.severityCriticalBorder
          : (isHigh ? ThreatLensColors.severityHighBorder : null),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SeverityBadge(severity: widget.severity, isCompact: true),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            widget.title,
                            style: ThreatLensTypography.titleMedium.copyWith(
                              fontWeight: FontWeight.w700,
                              fontSize: 13.5,
                              color: ThreatLensColors.deepNavy,
                            ),
                          ),
                        ),
                        if (widget.category != null) ...[
                          const SizedBox(width: 8),
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
                            decoration: BoxDecoration(
                              color: ThreatLensColors.surfaceElevated,
                              borderRadius: BorderRadius.circular(6),
                              border: Border.all(color: ThreatLensColors.border),
                            ),
                            child: Text(
                              widget.category!,
                              style: ThreatLensTypography.monoSmall.copyWith(
                                fontSize: 9.5,
                                fontWeight: FontWeight.bold,
                                color: ThreatLensColors.cyberCyan,
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(height: 4),
                    Row(
                      children: [
                        Text(
                          'Engine: ${widget.source}',
                          style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11),
                        ),
                        const SizedBox(width: 10),
                        Container(
                          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                          decoration: BoxDecoration(
                            color: ThreatLensColors.surfaceElevated,
                            borderRadius: BorderRadius.circular(4),
                          ),
                          child: Text(
                            'Confidence: ${(widget.confidence * 100).toInt()}%',
                            style: ThreatLensTypography.monoSmall.copyWith(
                              fontSize: 10,
                              fontWeight: FontWeight.w600,
                              color: widget.confidence >= 0.85
                                  ? ThreatLensColors.cyberCyan
                                  : ThreatLensColors.textMuted,
                            ),
                          ),
                        ),
                        if (widget.scoreContribution != null && widget.scoreContribution! > 0) ...[
                          const SizedBox(width: 8),
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                            decoration: BoxDecoration(
                              color: ThreatLensColors.getSeverityBg(widget.severity),
                              borderRadius: BorderRadius.circular(4),
                              border: Border.all(
                                color: ThreatLensColors.getSeverityColor(widget.severity).withValues(alpha: 0.3),
                              ),
                            ),
                            child: Text(
                              '+${widget.scoreContribution} pts',
                              style: ThreatLensTypography.monoSmall.copyWith(
                                fontSize: 10,
                                fontWeight: FontWeight.bold,
                                color: ThreatLensColors.getSeverityColor(widget.severity),
                              ),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ],
                ),
              ),
              IconButton(
                icon: Icon(
                  _isExpanded ? Icons.keyboard_arrow_up_rounded : Icons.keyboard_arrow_down_rounded,
                  color: ThreatLensColors.textMuted,
                  size: 20,
                ),
                onPressed: () {
                  setState(() {
                    _isExpanded = !_isExpanded;
                  });
                },
              ),
            ],
          ),
          const SizedBox(height: 10),
          Text(
            widget.explanation,
            style: ThreatLensTypography.bodyMedium.copyWith(
              color: ThreatLensColors.textSecondary,
              fontSize: 12.5,
            ),
          ),
          if (_isExpanded) ...[
            const SizedBox(height: 12),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: ThreatLensColors.surfaceElevated,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: ThreatLensColors.border),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      Text(
                        'FORENSIC EVIDENCE SNIPPET:',
                        style: ThreatLensTypography.monoSmall.copyWith(
                          fontWeight: FontWeight.w700,
                          fontSize: 10,
                          color: ThreatLensColors.textMuted,
                          letterSpacing: 0.5,
                        ),
                      ),
                      InkWell(
                        onTap: () {
                          Clipboard.setData(ClipboardData(text: widget.evidence));
                          ScaffoldMessenger.of(context).showSnackBar(
                            const SnackBar(
                              content: Text('Evidence snippet copied to clipboard'),
                              duration: Duration(seconds: 2),
                            ),
                          );
                        },
                        child: Row(
                          children: [
                            const Icon(Icons.copy_rounded, size: 12, color: ThreatLensColors.primaryGold),
                            const SizedBox(width: 4),
                            Text(
                              'COPY',
                              style: ThreatLensTypography.monoSmall.copyWith(
                                fontSize: 9.5,
                                color: ThreatLensColors.primaryGold,
                                fontWeight: FontWeight.bold,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  SelectableText(
                    widget.evidence,
                    style: ThreatLensTypography.monoMedium.copyWith(
                      color: ThreatLensColors.deepNavy,
                      fontSize: 11.5,
                    ),
                  ),
                ],
              ),
            ),
            if (widget.relatedIndicators.isNotEmpty) ...[
              const SizedBox(height: 10),
              Wrap(
                spacing: 6,
                runSpacing: 4,
                children: widget.relatedIndicators
                    .map(
                      (ind) => Container(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                        decoration: BoxDecoration(
                          color: Colors.white,
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: ThreatLensColors.border),
                        ),
                        child: Text(
                          ind,
                          style: ThreatLensTypography.monoSmall.copyWith(
                            fontSize: 10,
                            color: ThreatLensColors.textSecondary,
                          ),
                        ),
                      ),
                    )
                    .toList(),
              ),
            ],
          ],
        ],
      ),
    );
  }
}
