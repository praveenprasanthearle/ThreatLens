import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../models/evidence_detail_model.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import 'glass_card.dart';
import 'received_hop_chain_widget.dart';
import 'severity_badge.dart';

class EvidenceDetailDialog extends StatelessWidget {
  final EvidenceDetailModel evidence;

  const EvidenceDetailDialog({super.key, required this.evidence});

  Widget _buildAuthPill(String title, AuthCheckModel check) {
    Color color = check.passed
        ? ThreatLensColors.severitySafe
        : (check.status == 'none' ? ThreatLensColors.textMuted : ThreatLensColors.severityCritical);
    Color bg = check.passed
        ? ThreatLensColors.severitySafeBg
        : (check.status == 'none' ? ThreatLensColors.surfaceCanvas : ThreatLensColors.severityCriticalBg);

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withValues(alpha: 0.4)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            check.passed ? Icons.check_circle_rounded : (check.status == 'none' ? Icons.help_outline_rounded : Icons.cancel_rounded),
            color: color,
            size: 16,
          ),
          const SizedBox(width: 8),
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: ThreatLensTypography.monoSmall.copyWith(
                  fontWeight: FontWeight.bold,
                  fontSize: 11,
                  color: color,
                ),
              ),
              Text(
                check.status.toUpperCase(),
                style: ThreatLensTypography.bodySmall.copyWith(fontSize: 10),
              ),
            ],
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final parsed = evidence.parsedData ?? {};
    final sender = parsed['sender'] != null ? SenderModel.fromJson(parsed['sender']) : null;
    final auth = parsed['authentication'] != null ? EmailAuthResultsModel.fromJson(parsed['authentication']) : null;
    final hops = (parsed['received_chain'] as List<dynamic>?)
            ?.map((h) => ReceivedHopModel.fromJson(h))
            .toList() ??
        [];
    final urls = (parsed['urls'] as List<dynamic>?)
            ?.map((u) => ExtractedUrlModel.fromJson(u))
            .toList() ??
        [];
    final attachments = (parsed['attachments'] as List<dynamic>?)
            ?.map((a) => AttachmentMetadataModel.fromJson(a))
            .toList() ??
        [];
    final body = parsed['body'] as Map<String, dynamic>? ?? {};
    final inconsistencies = parsed['inconsistencies'] as Map<String, dynamic>? ?? {};

    return Dialog(
      backgroundColor: ThreatLensColors.surfaceCard,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: const BorderSide(color: ThreatLensColors.border),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 800, maxHeight: 750),
        child: DefaultTabController(
          length: 5,
          child: Column(
            children: [
              // Header Banner
              Padding(
                padding: const EdgeInsets.all(20),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Container(
                      padding: const EdgeInsets.all(10),
                      decoration: BoxDecoration(
                        color: ThreatLensColors.primaryGold.withValues(alpha: 0.15),
                        borderRadius: BorderRadius.circular(10),
                      ),
                      child: const Icon(Icons.mark_email_read_rounded, color: ThreatLensColors.primaryGold, size: 24),
                    ),
                    const SizedBox(width: 14),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            evidence.filename ?? 'Evidence Payload',
                            style: ThreatLensTypography.titleLarge,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          const SizedBox(height: 4),
                          Row(
                            children: [
                              Text(
                                'TYPE: ${evidence.evidenceType} • STATUS: ${evidence.processingStatus}',
                                style: ThreatLensTypography.monoSmall.copyWith(
                                  color: ThreatLensColors.cyberCyan,
                                  fontSize: 11,
                                ),
                              ),
                              if (evidence.sha256Hash != null) ...[
                                const SizedBox(width: 10),
                                InkWell(
                                  onTap: () {
                                    Clipboard.setData(ClipboardData(text: evidence.sha256Hash!));
                                    ScaffoldMessenger.of(context).showSnackBar(
                                      const SnackBar(content: Text('SHA-256 copied to clipboard')),
                                    );
                                  },
                                  child: Row(
                                    children: [
                                      const Icon(Icons.copy_rounded, size: 12, color: ThreatLensColors.textMuted),
                                      const SizedBox(width: 4),
                                      Text(
                                        'Copy SHA-256',
                                        style: ThreatLensTypography.monoSmall.copyWith(
                                          fontSize: 10,
                                          color: ThreatLensColors.textMuted,
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                              ],
                            ],
                          ),
                        ],
                      ),
                    ),
                    IconButton(
                      icon: const Icon(Icons.close_rounded, color: ThreatLensColors.textMuted),
                      onPressed: () => Navigator.of(context).pop(),
                    ),
                  ],
                ),
              ),
              const Divider(height: 1),

              // Navigation Tabs
              Container(
                color: ThreatLensColors.surfaceCanvas,
                child: const TabBar(
                  isScrollable: true,
                  indicatorColor: ThreatLensColors.primaryGold,
                  labelColor: ThreatLensColors.primaryGold,
                  unselectedLabelColor: ThreatLensColors.textMuted,
                  tabs: [
                    Tab(text: 'Envelope & Headers'),
                    Tab(text: 'Authentication'),
                    Tab(text: 'Hop Chain'),
                    Tab(text: 'URLs & Domains'),
                    Tab(text: 'Attachments & Body'),
                  ],
                ),
              ),

              // Tab Contents
              Expanded(
                child: TabBarView(
                  children: [
                    // 1. Envelope & Headers Tab
                    SingleChildScrollView(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          if (inconsistencies['has_inconsistency'] == true) ...[
                            Container(
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: ThreatLensColors.severityCriticalBg,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: ThreatLensColors.severityCriticalBorder),
                              ),
                              child: Row(
                                children: [
                                  const Icon(Icons.warning_amber_rounded, color: ThreatLensColors.severityCritical, size: 20),
                                  const SizedBox(width: 10),
                                  Expanded(
                                    child: Text(
                                      'SENDER MISMATCH DETECTED: Reply-To or Return-Path domain differs from the From sender.',
                                      style: ThreatLensTypography.bodySmall.copyWith(color: ThreatLensColors.severityCritical),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            const SizedBox(height: 16),
                          ],
                          GlassCard(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                _buildHeaderRow('From', sender != null ? '${sender.displayName} <${sender.email}>' : parsed['from'] ?? 'N/A'),
                                const Divider(height: 16),
                                _buildHeaderRow('Subject', parsed['subject'] ?? 'N/A'),
                                const Divider(height: 16),
                                _buildHeaderRow('Date', parsed['date'] ?? 'N/A'),
                                const Divider(height: 16),
                                _buildHeaderRow('Reply-To', parsed['reply_to'] ?? 'N/A'),
                                const Divider(height: 16),
                                _buildHeaderRow('Return-Path', parsed['return_path'] ?? 'N/A'),
                                const Divider(height: 16),
                                _buildHeaderRow('Message-ID', parsed['message_id'] ?? 'N/A'),
                                const Divider(height: 16),
                                _buildHeaderRow('Originating IP', parsed['originating_ip'] ?? 'N/A'),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),

                    // 2. Authentication Tab
                    SingleChildScrollView(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('EMAIL SECURITY AUTHENTICATION VERDICTS', style: ThreatLensTypography.sectionHeader),
                          const SizedBox(height: 16),
                          if (auth != null) ...[
                            Row(
                              children: [
                                Expanded(child: _buildAuthPill('SPF Protocol', auth.spf)),
                                const SizedBox(width: 10),
                                Expanded(child: _buildAuthPill('DKIM Signature', auth.dkim)),
                                const SizedBox(width: 10),
                                Expanded(child: _buildAuthPill('DMARC Alignment', auth.dmarc)),
                              ],
                            ),
                            const SizedBox(height: 20),
                            GlassCard(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text('AUTHENTICATION DETAILS & TELEMETRY', style: ThreatLensTypography.sectionHeader.copyWith(fontSize: 10)),
                                  const SizedBox(height: 12),
                                  Text('SPF Telemetry:', style: ThreatLensTypography.titleMedium.copyWith(fontSize: 12)),
                                  const SizedBox(height: 4),
                                  Text(auth.spf.details.isNotEmpty ? auth.spf.details : 'No raw SPF string available', style: ThreatLensTypography.monoSmall),
                                  const SizedBox(height: 12),
                                  Text('DKIM Signing Domain: ${auth.dkim.domain ?? "N/A"} • Selector: ${auth.dkim.selector ?? "N/A"}', style: ThreatLensTypography.bodySmall),
                                ],
                              ),
                            ),
                          ] else ...[
                            Text('No email authentication headers extracted for this artifact.', style: ThreatLensTypography.bodySmall),
                          ],
                        ],
                      ),
                    ),

                    // 3. Received Hop Chain Tab
                    SingleChildScrollView(
                      padding: const EdgeInsets.all(20),
                      child: ReceivedHopChainWidget(hops: hops),
                    ),

                    // 4. URLs & Domains Tab
                    SingleChildScrollView(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('EXTRACTED URLS & DOMAINS (${urls.length})', style: ThreatLensTypography.sectionHeader),
                          const SizedBox(height: 14),
                          if (urls.isEmpty) ...[
                            GlassCard(child: Center(child: Text('No external URLs detected in this email body.', style: ThreatLensTypography.bodySmall))),
                          ] else ...[
                            ListView.separated(
                              shrinkWrap: true,
                              physics: const NeverScrollableScrollPhysics(),
                              itemCount: urls.length,
                              separatorBuilder: (_, _) => const SizedBox(height: 10),
                              itemBuilder: (context, index) {
                                final u = urls[index];
                                return GlassCard(
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Row(
                                        children: [
                                          Expanded(
                                            child: Text(u.normalizedUrl, style: ThreatLensTypography.monoMedium.copyWith(color: ThreatLensColors.cyberCyan)),
                                          ),
                                          if (u.isIpAddress)
                                            Container(
                                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                                              decoration: BoxDecoration(color: ThreatLensColors.severityHighBg, borderRadius: BorderRadius.circular(4)),
                                              child: Text('IP-BASED', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 9, color: ThreatLensColors.severityHigh)),
                                            ),
                                          if (u.isShortener)
                                            Container(
                                              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                                              decoration: BoxDecoration(color: ThreatLensColors.severitySuspiciousBg, borderRadius: BorderRadius.circular(4)),
                                              child: Text('SHORTENER', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 9, color: ThreatLensColors.severitySuspicious)),
                                            ),
                                        ],
                                      ),
                                      const SizedBox(height: 4),
                                      Text('Domain: ${u.domain} • TLD: .${u.tld}', style: ThreatLensTypography.bodySmall),
                                    ],
                                  ),
                                );
                              },
                            ),
                          ],
                        ],
                      ),
                    ),

                    // 5. Attachments & Body Tab
                    SingleChildScrollView(
                      padding: const EdgeInsets.all(20),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('ATTACHMENTS (${attachments.length})', style: ThreatLensTypography.sectionHeader),
                          const SizedBox(height: 12),
                          if (attachments.isEmpty) ...[
                            GlassCard(child: Text('No MIME attachments detected.', style: ThreatLensTypography.bodySmall)),
                          ] else ...[
                            ListView.separated(
                              shrinkWrap: true,
                              physics: const NeverScrollableScrollPhysics(),
                              itemCount: attachments.length,
                              separatorBuilder: (_, _) => const SizedBox(height: 10),
                              itemBuilder: (context, index) {
                                final att = attachments[index];
                                return GlassCard(
                                  borderColor: att.hasDoubleExtension || att.isDangerousType ? ThreatLensColors.severityCriticalBorder : null,
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Row(
                                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                                        children: [
                                          Expanded(
                                            child: Text(att.filename, style: ThreatLensTypography.titleMedium.copyWith(fontWeight: FontWeight.w600)),
                                          ),
                                          if (att.hasDoubleExtension)
                                            const SeverityBadge(severity: 'CRITICAL', isCompact: true),
                                        ],
                                      ),
                                      const SizedBox(height: 4),
                                      Text('MIME: ${att.contentType} • Size: ${att.sizeBytes} bytes', style: ThreatLensTypography.bodySmall),
                                      const SizedBox(height: 6),
                                      Text('SHA-256: ${att.sha256Hash}', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.textMuted)),
                                    ],
                                  ),
                                );
                              },
                            ),
                          ],
                          const SizedBox(height: 20),
                          Text('DECODED EMAIL BODY', style: ThreatLensTypography.sectionHeader),
                          const SizedBox(height: 12),
                          GlassCard(
                            child: SelectableText(
                              body['plain_text'] != null && body['plain_text'].toString().isNotEmpty
                                  ? body['plain_text'].toString()
                                  : (body['html'] ?? 'No text body payload available.'),
                              style: ThreatLensTypography.monoSmall.copyWith(
                                color: ThreatLensColors.textPrimary,
                                height: 1.45,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildHeaderRow(String label, String value) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          width: 110,
          child: Text(label, style: ThreatLensTypography.labelMedium.copyWith(color: ThreatLensColors.textMuted)),
        ),
        Expanded(
          child: SelectableText(value, style: ThreatLensTypography.bodyMedium),
        ),
      ],
    );
  }
}
