import 'package:flutter/material.dart';
import '../models/evidence_detail_model.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';

class ReceivedHopChainWidget extends StatefulWidget {
  final List<ReceivedHopModel> hops;

  const ReceivedHopChainWidget({super.key, required this.hops});

  @override
  State<ReceivedHopChainWidget> createState() => _ReceivedHopChainWidgetState();
}

class _ReceivedHopChainWidgetState extends State<ReceivedHopChainWidget> {
  int? _expandedHopIndex;

  @override
  Widget build(BuildContext context) {
    if (widget.hops.isEmpty) {
      return GlassCard(
        child: Center(
          child: Text(
            'No Received: headers recorded in evidence.',
            style: ThreatLensTypography.bodySmall,
          ),
        ),
      );
    }

    return GlassCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                'FORENSIC RECEIVED HOP CHAIN',
                style: ThreatLensTypography.monoSmall.copyWith(
                  fontWeight: FontWeight.w700,
                  letterSpacing: 1.1,
                  color: ThreatLensColors.textMuted,
                ),
              ),
              Text(
                '${widget.hops.length} Hops Detected',
                style: ThreatLensTypography.monoSmall.copyWith(
                  color: ThreatLensColors.cyberCyan,
                  fontSize: 11,
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          ListView.builder(
            shrinkWrap: true,
            physics: const NeverScrollableScrollPhysics(),
            itemCount: widget.hops.length,
            itemBuilder: (context, index) {
              final hop = widget.hops[index];
              final isExpanded = _expandedHopIndex == index;
              final isLast = index == widget.hops.length - 1;

              return IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    // Hop Index Indicator
                    Column(
                      children: [
                        Container(
                          width: 24,
                          height: 24,
                          decoration: BoxDecoration(
                            shape: BoxShape.circle,
                            color: ThreatLensColors.surfaceCanvas,
                            border: Border.all(
                              color: index == 0
                                  ? ThreatLensColors.severityCritical
                                  : ThreatLensColors.primaryGold,
                              width: 1.5,
                            ),
                          ),
                          alignment: Alignment.center,
                          child: Text(
                            '${hop.hopNumber}',
                            style: ThreatLensTypography.monoSmall.copyWith(
                              fontSize: 10,
                              fontWeight: FontWeight.bold,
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
                    // Hop Content
                    Expanded(
                      child: Padding(
                        padding: EdgeInsets.only(bottom: isLast ? 0 : 16),
                        child: InkWell(
                          onTap: () {
                            setState(() {
                              _expandedHopIndex = isExpanded ? null : index;
                            });
                          },
                          borderRadius: BorderRadius.circular(8),
                          child: Container(
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: ThreatLensColors.surfaceCanvas,
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(
                                color: isExpanded
                                    ? ThreatLensColors.primaryGold.withValues(alpha: 0.4)
                                    : ThreatLensColors.borderSubtle,
                              ),
                            ),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Row(
                                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                                  children: [
                                    Expanded(
                                      child: Text(
                                        'From: ${hop.fromHost}',
                                        style: ThreatLensTypography.titleMedium.copyWith(
                                          fontSize: 13,
                                          fontWeight: FontWeight.w600,
                                        ),
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                      ),
                                    ),
                                    if (hop.ip != null)
                                      Container(
                                        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                                        decoration: BoxDecoration(
                                          color: ThreatLensColors.surfaceElevated,
                                          borderRadius: BorderRadius.circular(4),
                                        ),
                                        child: Text(
                                          hop.ip!,
                                          style: ThreatLensTypography.monoSmall.copyWith(
                                            fontSize: 10,
                                            color: hop.isPrivateIp
                                                ? ThreatLensColors.textMuted
                                                : ThreatLensColors.cyberCyan,
                                          ),
                                        ),
                                      ),
                                  ],
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  'By: ${hop.byHost} (${hop.protocol})',
                                  style: ThreatLensTypography.bodySmall,
                                ),
                                if (isExpanded) ...[
                                  const SizedBox(height: 10),
                                  const Divider(height: 10),
                                  Text(
                                    'TIMESTAMP: ${hop.timestamp}',
                                    style: ThreatLensTypography.monoSmall.copyWith(
                                      fontSize: 10,
                                      color: ThreatLensColors.textMuted,
                                    ),
                                  ),
                                  const SizedBox(height: 6),
                                  SelectableText(
                                    hop.rawHop,
                                    style: ThreatLensTypography.monoSmall.copyWith(
                                      fontSize: 10,
                                      color: ThreatLensColors.textSecondary,
                                    ),
                                  ),
                                ],
                              ],
                            ),
                          ),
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
