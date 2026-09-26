import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';

class EvidenceCard extends StatelessWidget {
  final String evidenceType;
  final String? filename;
  final int? fileSize;
  final String? sha256Hash;
  final String status;
  final VoidCallback? onTap;

  const EvidenceCard({
    super.key,
    required this.evidenceType,
    this.filename,
    this.fileSize,
    this.sha256Hash,
    this.status = 'PARSED',
    this.onTap,
  });

  String _formatSize(int? bytes) {
    if (bytes == null) return '0 KB';
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB';
  }

  @override
  Widget build(BuildContext context) {
    return GlassCard(
      onTap: onTap,
      padding: const EdgeInsets.all(16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                padding: const EdgeInsets.all(9),
                decoration: BoxDecoration(
                  color: ThreatLensColors.goldSubtleBg,
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: ThreatLensColors.goldSubtleBorder),
                ),
                child: const Icon(
                  Icons.fingerprint_rounded,
                  color: ThreatLensColors.primaryGold,
                  size: 20,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      filename ?? 'Raw Evidence Artifact',
                      style: ThreatLensTypography.titleMedium.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '$evidenceType • ${_formatSize(fileSize)}',
                      style: ThreatLensTypography.bodySmall,
                    ),
                  ],
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: ThreatLensColors.surfaceElevated,
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: ThreatLensColors.border),
                ),
                child: Text(
                  status.toUpperCase(),
                  style: ThreatLensTypography.monoSmall.copyWith(
                    fontSize: 10,
                    fontWeight: FontWeight.w700,
                    color: ThreatLensColors.cyberCyan,
                  ),
                ),
              ),
            ],
          ),
          if (sha256Hash != null && sha256Hash!.isNotEmpty) ...[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: ThreatLensColors.surfaceElevated,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: ThreatLensColors.border),
              ),
              child: Row(
                children: [
                  Text(
                    'SHA-256: ',
                    style: ThreatLensTypography.monoSmall.copyWith(
                      color: ThreatLensColors.textMuted,
                      fontSize: 10,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  Expanded(
                    child: Text(
                      sha256Hash!,
                      style: ThreatLensTypography.monoSmall.copyWith(
                        fontSize: 10,
                        color: ThreatLensColors.textPrimary,
                      ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  InkWell(
                    onTap: () {
                      Clipboard.setData(ClipboardData(text: sha256Hash!));
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(
                          content: Text('SHA-256 Hash copied to clipboard'),
                          duration: Duration(seconds: 1),
                        ),
                      );
                    },
                    child: const Padding(
                      padding: EdgeInsets.all(2.0),
                      child: Icon(Icons.copy_rounded, size: 14, color: ThreatLensColors.textMuted),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }
}
