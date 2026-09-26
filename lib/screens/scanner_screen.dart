import 'dart:typed_data';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../models/scan_result_model.dart';
import '../providers/navigation_provider.dart';
import '../services/scanner_service.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/finding_card.dart';
import '../widgets/glass_card.dart';
import '../widgets/severity_badge.dart';
import '../widgets/threat_score_card.dart';

class ScannerScreen extends StatefulWidget {
  const ScannerScreen({super.key});

  @override
  State<ScannerScreen> createState() => _ScannerScreenState();
}

class _ScannerScreenState extends State<ScannerScreen> {
  final ScannerService _scannerService = ScannerService();
  final TextEditingController _contentController = TextEditingController();
  final TextEditingController _titleController = TextEditingController();

  String _selectedScanType = 'EML_FILE'; // EML_FILE, EML_TEXT, HEADERS, URL
  String? _pickedFileName;
  Uint8List? _pickedFileBytes;
  int? _pickedFileSize;

  bool _isScanning = false;
  bool _isPromoting = false;
  QuickScanResultModel? _scanResult;
  String? _errorMessage;

  // Preset Samples for Analysts
  final Map<String, String> _samples = {
    'Phishing Credential Lure': '''From: "Microsoft Security Team" <security@micros0ft-security-auth.com>
Reply-To: security-checkpoint@micros0ft-security-auth.com
Return-Path: bounce@attacker-relay.net
Subject: URGENT: Final Notice - Password Expiring Today
Date: Fri, 28 Aug 2026 12:00:00 +0000
Authentication-Results: mx.threatlens.sec; spf=fail (client-ip=198.51.100.22); dkim=none; dmarc=fail

Dear Employee,

Your corporate access will be suspended within 24 hours due to an unverified security compliance update. 
Action required today: Sign in immediately to verify your credentials and keep same password.

Access Portal: http://198.51.100.99:8080/portal/auth.php?token=92847

Threat Intelligence Defense Team''',

    'BEC Executive Wire Fraud': '''From: "CEO Jonathan Vance" <jvance@legit-enterprise.com>
Reply-To: jvance.private@executive-mergers.xyz
Return-Path: bounce@mailer-spoof.net
Subject: Confidential Acquisition - Wire Transfer Required ASAP
Date: Fri, 28 Aug 2026 14:15:00 +0000
Authentication-Results: mx.threatlens.sec; spf=softfail; dkim=fail; dmarc=fail

Hi Team,

Please process an urgent wire transfer for \$480,000 for the confidential acquisition we discussed.
Keep this strictly confidential and handle privately without notifying standard finance queues today.
Send the swift confirmation once transmitted to this address.

Regards,
Jonathan Vance
Chief Executive Officer''',

    'Suspicious Punycode & IP URL': 'http://198.51.100.44:8080/vpn/login.php?dest=https://xn--appl-43d.com',

    'Clean Enterprise Notification': '''From: "ThreatLens Notifications" <notifications@threatlens.sec>
Reply-To: support@threatlens.sec
Return-Path: bounce@threatlens.sec
Subject: Scheduled System Maintenance Window Complete
Date: Fri, 28 Aug 2026 08:00:00 +0000
Authentication-Results: mx.threatlens.sec; spf=pass (client-ip=192.0.2.1); dkim=pass (domain=threatlens.sec); dmarc=pass

The scheduled security platform update has been completed with zero downtime. All heuristic scanning engines remain active.''',
  };

  void _loadSample(String sampleKey) {
    setState(() {
      _contentController.text = _samples[sampleKey] ?? '';
      if (sampleKey.contains('URL')) {
        _selectedScanType = 'URL';
      } else if (sampleKey.contains('Headers')) {
        _selectedScanType = 'HEADERS';
      } else {
        _selectedScanType = 'EML_TEXT';
      }
      _errorMessage = null;
    });
  }

  Future<void> _pickFile() async {
    try {
      final result = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['eml', 'msg', 'txt'],
        withData: true,
      );

      if (result != null && result.files.isNotEmpty) {
        final file = result.files.first;
        if (file.bytes == null) {
          setState(() => _errorMessage = 'Unable to read file content.');
          return;
        }

        if (file.size > 25 * 1024 * 1024) {
          setState(() => _errorMessage = 'File exceeds 25 MB forensic limit (${(file.size / (1024 * 1024)).toStringAsFixed(1)} MB).');
          return;
        }

        setState(() {
          _pickedFileName = file.name;
          _pickedFileBytes = file.bytes;
          _pickedFileSize = file.size;
          _errorMessage = null;
        });
      }
    } catch (e) {
      setState(() => _errorMessage = 'File picker error: $e');
    }
  }

  Future<void> _runScan() async {
    if (_selectedScanType == 'EML_FILE') {
      if (_pickedFileBytes == null || _pickedFileName == null) {
        setState(() => _errorMessage = 'Please select an email file (.eml, .msg, .txt) to scan.');
        return;
      }

      setState(() {
        _isScanning = true;
        _errorMessage = null;
        _scanResult = null;
      });

      try {
        final result = await _scannerService.quickScanUpload(
          fileBytes: _pickedFileBytes!,
          filename: _pickedFileName!,
        );
        setState(() {
          _scanResult = result;
          _isScanning = false;
        });
      } catch (e) {
        setState(() {
          _errorMessage = 'Scan failed: ${e.toString().replaceAll('Exception: ', '')}';
          _isScanning = false;
        });
      }
      return;
    }

    final text = _contentController.text.trim();
    if (text.isEmpty) {
      setState(() => _errorMessage = 'Please enter or paste telemetry content to scan.');
      return;
    }

    setState(() {
      _isScanning = true;
      _errorMessage = null;
      _scanResult = null;
    });

    try {
      final result = await _scannerService.quickScan(
        scanType: _selectedScanType,
        content: text,
      );
      setState(() {
        _scanResult = result;
        _isScanning = false;
      });
    } catch (e) {
      setState(() {
        _errorMessage = 'Scan failed: ${e.toString().replaceAll('Exception: ', '')}';
        _isScanning = false;
      });
    }
  }

  Future<void> _promoteToCase() async {
    if (_scanResult == null) return;
    _titleController.text = 'Incident: ${_scanResult!.classification} via ${_scanResult!.scanType}';

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: ThreatLensColors.surfaceCard,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: ThreatLensColors.border),
        ),
        title: Row(
          children: [
            const Icon(Icons.folder_shared_rounded, color: ThreatLensColors.primaryGold, size: 22),
            const SizedBox(width: 10),
            Text('Promote to Investigation Case', style: ThreatLensTypography.titleLarge),
          ],
        ),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Convert this quick scan and its ${_scanResult!.findings.length} findings into a persistent forensic investigation case container.',
              style: ThreatLensTypography.bodySmall,
            ),
            const SizedBox(height: 16),
            TextField(
              controller: _titleController,
              decoration: const InputDecoration(
                labelText: 'Case Title',
                prefixIcon: Icon(Icons.title_rounded, color: ThreatLensColors.textMuted, size: 18),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('CANCEL'),
          ),
          ElevatedButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('CREATE CASE'),
          ),
        ],
      ),
    );

    if (confirmed == true) {
      setState(() => _isPromoting = true);
      try {
        await _scannerService.promoteScan(
          _scanResult!,
          customTitle: _titleController.text.trim(),
        );
        setState(() => _isPromoting = false);
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(
              content: Text('Successfully promoted scan to permanent Investigation Case!'),
              backgroundColor: ThreatLensColors.severitySafe,
            ),
          );
          // Navigate to cases tab
          context.read<NavigationProvider>().setTab(NavigationTab.investigations);
        }
      } catch (e) {
        setState(() => _isPromoting = false);
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Text('Promotion failed: $e'),
              backgroundColor: ThreatLensColors.severityCritical,
            ),
          );
        }
      }
    }
  }

  @override
  void dispose() {
    _contentController.dispose();
    _titleController.dispose();
    super.dispose();
  }

  String _formatFileSize(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MB';
  }

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Header
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Instant Threat Scanner', style: ThreatLensTypography.displayMedium),
                  const SizedBox(height: 4),
                  Text('Multi-Engine Heuristic Analysis & Live Forensic Scanner', style: ThreatLensTypography.bodySmall),
                ],
              ),
              if (_scanResult != null)
                ElevatedButton.icon(
                  onPressed: _isPromoting ? null : _promoteToCase,
                  icon: _isPromoting
                      ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.black))
                      : const Icon(Icons.folder_shared_rounded, size: 16),
                  label: Text(_isPromoting ? 'PROMOTING...' : 'SAVE TO CASE'),
                ),
            ],
          ),
          const SizedBox(height: 20),

          // Scan Input Box
          GlassCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                // Scan Vector Selector Chips
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Text(
                      'SCAN VECTOR:',
                      style: ThreatLensTypography.sectionHeader,
                    ),
                    const SizedBox(width: 4),
                    _buildVectorChip('Upload File (.EML / .MSG)', 'EML_FILE', Icons.upload_file_rounded),
                    _buildVectorChip('Raw Email Text', 'EML_TEXT', Icons.mail_outline_rounded),
                    _buildVectorChip('Raw Headers', 'HEADERS', Icons.dns_outlined),
                    _buildVectorChip('Suspicious URL', 'URL', Icons.link_rounded),
                  ],
                ),
                const SizedBox(height: 14),

                // Quick Presets (Available for text vectors)
                if (_selectedScanType != 'EML_FILE') ...[
                  Row(
                    children: [
                      Text('PRESETS', style: ThreatLensTypography.sectionHeader),
                      const SizedBox(width: 8),
                      Expanded(
                        child: SingleChildScrollView(
                          scrollDirection: Axis.horizontal,
                          child: Row(
                            children: _samples.keys.map((k) {
                              return Padding(
                                padding: const EdgeInsets.only(right: 6),
                                child: ActionChip(
                                  label: Text(k, style: ThreatLensTypography.bodySmall.copyWith(fontSize: 11)),
                                  backgroundColor: ThreatLensColors.surfaceCanvas,
                                  side: const BorderSide(color: ThreatLensColors.borderSubtle),
                                  onPressed: () => _loadSample(k),
                                ),
                              );
                            }).toList(),
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 14),
                ],

                // Input Area: File Picker vs Text Input
                if (_selectedScanType == 'EML_FILE') ...[
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(vertical: 28, horizontal: 20),
                    decoration: BoxDecoration(
                      color: ThreatLensColors.surfaceCanvas,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: _pickedFileName != null ? ThreatLensColors.primaryGold : ThreatLensColors.border,
                        width: 1.5,
                      ),
                    ),
                    child: Column(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Icon(
                          _pickedFileName != null ? Icons.check_circle_outline_rounded : Icons.cloud_upload_outlined,
                          size: 42,
                          color: _pickedFileName != null ? ThreatLensColors.severityLow : ThreatLensColors.primaryGold,
                        ),
                        const SizedBox(height: 12),
                        Text(
                          _pickedFileName ?? 'Select forensic email file (.eml, .msg, .txt)',
                          style: ThreatLensTypography.titleMedium.copyWith(
                            color: _pickedFileName != null ? ThreatLensColors.deepNavy : ThreatLensColors.textSecondary,
                            fontWeight: _pickedFileName != null ? FontWeight.bold : FontWeight.normal,
                          ),
                          textAlign: TextAlign.center,
                        ),
                        if (_pickedFileSize != null) ...[
                          const SizedBox(height: 4),
                          Text(
                            'Size: ${_formatFileSize(_pickedFileSize!)} • Validated under 25 MB limit',
                            style: ThreatLensTypography.monoSmall.copyWith(
                              fontSize: 11,
                              color: ThreatLensColors.textMuted,
                            ),
                          ),
                        ],
                        const SizedBox(height: 14),
                        ElevatedButton.icon(
                          onPressed: _isScanning ? null : _pickFile,
                          icon: const Icon(Icons.attach_file_rounded, size: 16),
                          label: Text(_pickedFileName != null ? 'CHANGE FILE' : 'BROWSE FILES'),
                          style: ElevatedButton.styleFrom(
                            backgroundColor: ThreatLensColors.surfaceElevated,
                            foregroundColor: ThreatLensColors.deepNavy,
                            side: const BorderSide(color: ThreatLensColors.border),
                          ),
                        ),
                      ],
                    ),
                  ),
                ] else ...[
                  // Text Input Area
                  TextField(
                    controller: _contentController,
                    maxLines: 8,
                    style: ThreatLensTypography.monoSmall,
                    decoration: InputDecoration(
                      hintText: _selectedScanType == 'URL'
                          ? 'Enter suspicious URL (e.g. http://198.51.100.77/portal or https://xn--appl-43d.com)...'
                          : 'Paste raw email payload, RFC 822 MIME source, or header dump here...',
                      filled: true,
                      fillColor: ThreatLensColors.surfaceCanvas,
                      border: OutlineInputBorder(
                        borderRadius: BorderRadius.circular(10),
                        borderSide: const BorderSide(color: ThreatLensColors.border),
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 14),

                if (_errorMessage != null) ...[
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: ThreatLensColors.severityCriticalBg,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: ThreatLensColors.severityCriticalBorder),
                    ),
                    child: Row(
                      children: [
                        const Icon(Icons.error_outline_rounded, color: ThreatLensColors.severityCritical, size: 16),
                        const SizedBox(width: 8),
                        Expanded(child: Text(_errorMessage!, style: ThreatLensTypography.bodySmall.copyWith(color: ThreatLensColors.severityCritical))),
                      ],
                    ),
                  ),
                  const SizedBox(height: 14),
                ],

                // Action Buttons
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    TextButton.icon(
                      onPressed: () {
                        setState(() {
                          _contentController.clear();
                          _pickedFileName = null;
                          _pickedFileBytes = null;
                          _pickedFileSize = null;
                          _scanResult = null;
                          _errorMessage = null;
                        });
                      },
                      icon: const Icon(Icons.clear_all_rounded, size: 18),
                      label: const Text('CLEAR'),
                    ),
                    ElevatedButton.icon(
                      onPressed: _isScanning ? null : _runScan,
                      icon: _isScanning
                          ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.black))
                          : const Icon(Icons.radar_rounded, size: 18),
                      label: Text(_isScanning ? 'ANALYZING TELEMETRY...' : 'SCAN & ANALYZE'),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),

          // Scan Results View
          if (_scanResult != null) ...[
            Text('FORENSIC SCAN RESULTS', style: ThreatLensTypography.sectionHeader),
            const SizedBox(height: 12),

            // Top Assessment Summary Glass Card
            GlassCard(
              borderColor: _scanResult!.severity == 'CRITICAL'
                  ? ThreatLensColors.severityCriticalBorder
                  : (_scanResult!.severity == 'HIGH' ? ThreatLensColors.severityHighBorder : null),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: [
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              children: [
                                SeverityBadge(severity: _scanResult!.severity),
                                const SizedBox(width: 10),
                                Container(
                                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                                  decoration: BoxDecoration(
                                    color: ThreatLensColors.primaryGold.withValues(alpha: 0.12),
                                    borderRadius: BorderRadius.circular(6),
                                    border: Border.all(color: ThreatLensColors.primaryGold.withValues(alpha: 0.4)),
                                  ),
                                  child: Text(
                                    _scanResult!.classification,
                                    style: ThreatLensTypography.monoSmall.copyWith(
                                      color: ThreatLensColors.primaryGold,
                                      fontWeight: FontWeight.bold,
                                      fontSize: 11,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                            const SizedBox(height: 12),
                            Text(_scanResult!.summary, style: ThreatLensTypography.titleMedium),
                            const SizedBox(height: 8),
                            Text(
                              'CONFIDENCE: ${(_scanResult!.confidence * 100).toInt()}% • SHA-256: ${_scanResult!.sha256Hash.substring(0, 24)}...',
                              style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.textMuted),
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(width: 16),
                      ThreatScoreGauge(
                        score: _scanResult!.threatScore,
                        severity: _scanResult!.severity,
                        size: 90,
                      ),
                    ],
                  ),

                  if (_scanResult!.attackTypes.isNotEmpty) ...[
                    const SizedBox(height: 14),
                    const Divider(height: 1),
                    const SizedBox(height: 10),
                    Text('IDENTIFIED ATTACK VECTORS:', style: ThreatLensTypography.sectionHeader.copyWith(fontSize: 10)),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 6,
                      runSpacing: 4,
                      children: _scanResult!.attackTypes.map((a) {
                        return Container(
                          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                          decoration: BoxDecoration(
                            color: ThreatLensColors.surfaceElevated,
                            borderRadius: BorderRadius.circular(6),
                            border: Border.all(color: ThreatLensColors.border),
                          ),
                          child: Text(
                            a,
                            style: ThreatLensTypography.bodySmall.copyWith(fontSize: 10.5, color: ThreatLensColors.textSecondary),
                          ),
                        );
                      }).toList(),
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(height: 20),

            // Findings Breakdown
            Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Text(
                  'DISCOVERED FINDINGS (${_scanResult!.findings.length})',
                  style: ThreatLensTypography.sectionHeader,
                ),
                Text(
                  '${_scanResult!.findings.where((f) => f.severity == "CRITICAL" || f.severity == "HIGH").length} Critical/High',
                  style: ThreatLensTypography.badgeText.copyWith(color: ThreatLensColors.severityHigh, fontSize: 11),
                ),
              ],
            ),
            const SizedBox(height: 10),

            if (_scanResult!.findings.isEmpty) ...[
              GlassCard(
                child: Center(
                  child: Padding(
                    padding: const EdgeInsets.all(20),
                    child: Text('No forensic risk indicators discovered.', style: ThreatLensTypography.bodyMedium),
                  ),
                ),
              ),
            ] else ...[
              ListView.separated(
                shrinkWrap: true,
                physics: const NeverScrollableScrollPhysics(),
                itemCount: _scanResult!.findings.length,
                separatorBuilder: (_, _) => const SizedBox(height: 10),
                itemBuilder: (context, index) {
                  final f = _scanResult!.findings[index];
                  return FindingCard(
                    title: f.type.replaceAll('_', ' '),
                    severity: f.severity,
                    confidence: f.confidence,
                    explanation: f.explanation,
                    evidence: f.evidence,
                    source: f.source,
                    relatedIndicators: f.relatedIndicators,
                  );
                },
              ),
            ],
          ],
        ],
      ),
    );
  }

  Widget _buildVectorChip(String label, String value, IconData icon) {
    final isSelected = _selectedScanType == value;
    return ChoiceChip(
      avatar: Icon(icon, size: 14, color: isSelected ? ThreatLensColors.deepNavy : ThreatLensColors.textMuted),
      label: Text(
        label,
        style: ThreatLensTypography.bodySmall.copyWith(
          fontSize: 11.5,
          color: isSelected ? ThreatLensColors.deepNavy : ThreatLensColors.textSecondary,
          fontWeight: isSelected ? FontWeight.w700 : FontWeight.normal,
        ),
      ),
      selected: isSelected,
      selectedColor: ThreatLensColors.goldSubtleBg,
      backgroundColor: Colors.white,
      side: BorderSide(color: isSelected ? ThreatLensColors.primaryGold : ThreatLensColors.border),
      onSelected: (selected) {
        if (selected) {
          setState(() {
            _selectedScanType = value;
            _scanResult = null;
            _errorMessage = null;
          });
        }
      },
    );
  }
}
