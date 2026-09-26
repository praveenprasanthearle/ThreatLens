import 'dart:typed_data';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../providers/dashboard_provider.dart';
import '../services/evidence_service.dart';
import '../services/investigation_service.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/premium_button.dart';

enum EvidenceInputMode { fileEml, rawEmail, headers, url, none }

class NewInvestigationDialog extends StatefulWidget {
  const NewInvestigationDialog({super.key});

  @override
  State<NewInvestigationDialog> createState() => _NewInvestigationDialogState();
}

class _NewInvestigationDialogState extends State<NewInvestigationDialog> {
  final _formKey = GlobalKey<FormState>();
  final _titleController = TextEditingController();
  final _summaryController = TextEditingController();
  final _rawTextController = TextEditingController();
  final _urlController = TextEditingController();

  EvidenceInputMode _mode = EvidenceInputMode.fileEml;
  String? _pickedFileName;
  Uint8List? _pickedFileBytes;
  bool _isSubmitting = false;

  final InvestigationService _invService = InvestigationService();
  final EvidenceService _evidenceService = EvidenceService();

  @override
  void dispose() {
    _titleController.dispose();
    _summaryController.dispose();
    _rawTextController.dispose();
    _urlController.dispose();
    super.dispose();
  }

  void _pickEmlFile() async {
    try {
      final result = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['eml', 'msg', 'txt'],
        withData: true,
      );

      if (result != null && result.files.isNotEmpty) {
        final file = result.files.first;
        if (file.bytes == null) {
          if (mounted) {
            ScaffoldMessenger.of(context).showSnackBar(
              const SnackBar(content: Text('Could not read file data. Please try another file.')),
            );
          }
          return;
        }

        // Validate max 25 MB size limit
        if (file.size > 25 * 1024 * 1024) {
          if (mounted) {
            ScaffoldMessenger.of(context).showSnackBar(
              const SnackBar(
                backgroundColor: ThreatLensColors.severityCritical,
                content: Text('File exceeds 25 MB forensic ingestion limit. Please upload an artifact under 25 MB.'),
              ),
            );
          }
          return;
        }

        setState(() {
          _pickedFileName = file.name;
          _pickedFileBytes = file.bytes;
          if (_titleController.text.isEmpty) {
            _titleController.text = 'Investigation: ${file.name}';
          }
        });
      }
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('File selection error: $e')),
      );
    }
  }

  void _submit() async {
    if (!_formKey.currentState!.validate()) return;

    // Validate evidence requirements per mode
    if (_mode == EvidenceInputMode.fileEml && _pickedFileBytes == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          backgroundColor: ThreatLensColors.severityHigh,
          content: Text('Please select an .eml, .msg, or .txt file to ingest before proceeding.'),
        ),
      );
      return;
    }
    if (_mode == EvidenceInputMode.rawEmail && _rawTextController.text.trim().isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          backgroundColor: ThreatLensColors.severityHigh,
          content: Text('Please paste RFC 822 email content to ingest.'),
        ),
      );
      return;
    }
    if (_mode == EvidenceInputMode.headers && _rawTextController.text.trim().isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          backgroundColor: ThreatLensColors.severityHigh,
          content: Text('Please paste email headers dump to ingest.'),
        ),
      );
      return;
    }
    if (_mode == EvidenceInputMode.url && _urlController.text.trim().isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          backgroundColor: ThreatLensColors.severityHigh,
          content: Text('Please provide a target URL to analyze.'),
        ),
      );
      return;
    }

    setState(() => _isSubmitting = true);

    try {
      // 1. Create Investigation
      final inv = await _invService.createInvestigation(
        title: _titleController.text.trim(),
        summary: _summaryController.text.trim().isNotEmpty ? _summaryController.text.trim() : null,
      );

      // 2. Ingest Evidence according to selected mode
      if (_mode == EvidenceInputMode.fileEml && _pickedFileBytes != null) {
        await _evidenceService.uploadEmlBytes(
          investigationId: inv.id,
          filename: _pickedFileName ?? 'evidence.eml',
          fileBytes: _pickedFileBytes!,
        );
      } else if (_mode == EvidenceInputMode.rawEmail && _rawTextController.text.trim().isNotEmpty) {
        await _evidenceService.submitRawEmail(
          investigationId: inv.id,
          rawContent: _rawTextController.text.trim(),
        );
      } else if (_mode == EvidenceInputMode.headers && _rawTextController.text.trim().isNotEmpty) {
        await _evidenceService.submitHeaders(
          investigationId: inv.id,
          headersText: _rawTextController.text.trim(),
        );
      } else if (_mode == EvidenceInputMode.url && _urlController.text.trim().isNotEmpty) {
        await _evidenceService.submitUrl(
          investigationId: inv.id,
          url: _urlController.text.trim(),
        );
      }

      // Refresh Dashboard Provider
      if (mounted) {
        context.read<DashboardProvider>().fetchDashboardStats();
        Navigator.of(context).pop();
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            backgroundColor: ThreatLensColors.severitySafeBg,
            content: Text('Investigation ${inv.id} initialized with evidence!'),
          ),
        );
      }
    } catch (e) {
      if (mounted) {
        setState(() => _isSubmitting = false);
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            backgroundColor: ThreatLensColors.severityCriticalBg,
            content: Text('Error initializing investigation: $e'),
          ),
        );
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Dialog(
      backgroundColor: ThreatLensColors.surfaceCard,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(16),
        side: const BorderSide(color: ThreatLensColors.border),
      ),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 560),
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Form(
            key: _formKey,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Row(
                      children: [
                        Container(
                          padding: const EdgeInsets.all(8),
                          decoration: BoxDecoration(
                            color: ThreatLensColors.primaryGold.withValues(alpha: 0.15),
                            borderRadius: BorderRadius.circular(8),
                          ),
                          child: const Icon(Icons.shield_outlined, color: ThreatLensColors.primaryGold, size: 20),
                        ),
                        const SizedBox(width: 12),
                        Text('Initialize Case & Ingest Evidence', style: ThreatLensTypography.titleLarge),
                      ],
                    ),
                    IconButton(
                      icon: const Icon(Icons.close_rounded, color: ThreatLensColors.textMuted),
                      onPressed: () => Navigator.of(context).pop(),
                    ),
                  ],
                ),
                const SizedBox(height: 18),
                TextFormField(
                  controller: _titleController,
                  autofocus: true,
                  decoration: const InputDecoration(
                    labelText: 'Investigation Case Title',
                    hintText: 'e.g. Spear-Phishing Campaign Targeting Finance',
                  ),
                  validator: (val) {
                    if (val == null || val.trim().length < 3) {
                      return 'Please enter a case title';
                    }
                    return null;
                  },
                ),
                const SizedBox(height: 14),
                TextFormField(
                  controller: _summaryController,
                  maxLines: 2,
                  decoration: const InputDecoration(
                    labelText: 'Incident Telemetry & Context (Optional)',
                    hintText: 'Initial reporter, affected mailbox, SOC notes...',
                  ),
                ),
                const SizedBox(height: 18),

                // Evidence Type Selector
                Text(
                  'INITIAL EVIDENCE INGESTION',
                  style: ThreatLensTypography.sectionHeader,
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    _buildModeChip('Upload .EML', EvidenceInputMode.fileEml, Icons.upload_file_rounded),
                    _buildModeChip('Raw Email Text', EvidenceInputMode.rawEmail, Icons.text_snippet_rounded),
                    _buildModeChip('Headers Dump', EvidenceInputMode.headers, Icons.receipt_long_rounded),
                    _buildModeChip('Suspicious URL', EvidenceInputMode.url, Icons.link_rounded),
                  ],
                ),
                const SizedBox(height: 16),

                // Evidence Input Fields based on mode
                if (_mode == EvidenceInputMode.fileEml) ...[
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(18),
                    decoration: BoxDecoration(
                      color: ThreatLensColors.surfaceCanvas,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: ThreatLensColors.border, style: BorderStyle.solid),
                    ),
                    child: Column(
                      children: [
                        const Icon(Icons.cloud_upload_outlined, size: 36, color: ThreatLensColors.primaryGold),
                        const SizedBox(height: 10),
                        Text(
                          _pickedFileName ?? 'Select .EML or raw message file from system',
                          style: ThreatLensTypography.bodyMedium.copyWith(
                            color: _pickedFileName != null ? ThreatLensColors.cyberCyan : ThreatLensColors.textSecondary,
                            fontWeight: _pickedFileName != null ? FontWeight.bold : FontWeight.normal,
                          ),
                          textAlign: TextAlign.center,
                        ),
                        const SizedBox(height: 12),
                        OutlinedButton.icon(
                          onPressed: _pickEmlFile,
                          icon: const Icon(Icons.attach_file_rounded, size: 16),
                          label: Text(_pickedFileName != null ? 'Change File' : 'Browse File'),
                        ),
                      ],
                    ),
                  ),
                ] else if (_mode == EvidenceInputMode.rawEmail) ...[
                  TextFormField(
                    controller: _rawTextController,
                    maxLines: 4,
                    decoration: const InputDecoration(
                      labelText: 'Paste RFC 822 Raw Email Content',
                      hintText: 'From: sender@domain.com\nTo: recipient@corp.com\nSubject: ...',
                    ),
                  ),
                ] else if (_mode == EvidenceInputMode.headers) ...[
                  TextFormField(
                    controller: _rawTextController,
                    maxLines: 4,
                    decoration: const InputDecoration(
                      labelText: 'Paste Email Headers Dump',
                      hintText: 'Received: from ...\nAuthentication-Results: ...\nFrom: ...',
                    ),
                  ),
                ] else if (_mode == EvidenceInputMode.url) ...[
                  TextFormField(
                    controller: _urlController,
                    decoration: const InputDecoration(
                      labelText: 'Suspicious Target URL',
                      hintText: 'http://example-lookalike-domain.xyz/auth/login.php',
                      prefixIcon: Icon(Icons.link_rounded, size: 20),
                    ),
                  ),
                ],
                const SizedBox(height: 24),

                Row(
                  mainAxisAlignment: MainAxisAlignment.end,
                  children: [
                    TextButton(
                      onPressed: _isSubmitting ? null : () => Navigator.of(context).pop(),
                      child: Text('Cancel', style: ThreatLensTypography.bodyMedium),
                    ),
                    const SizedBox(width: 12),
                    PremiumButton(
                      label: 'CREATE & INGEST',
                      isLoading: _isSubmitting,
                      onPressed: _submit,
                      icon: Icons.shield_rounded,
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildModeChip(String label, EvidenceInputMode mode, IconData icon) {
    final isSelected = _mode == mode;
    return ChoiceChip(
      label: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, size: 14, color: isSelected ? ThreatLensColors.deepNavy : ThreatLensColors.textMuted),
          const SizedBox(width: 6),
          Text(label),
        ],
      ),
      selected: isSelected,
      onSelected: (selected) {
        if (selected) setState(() => _mode = mode);
      },
      selectedColor: ThreatLensColors.goldSubtleBg,
      backgroundColor: Colors.white,
      labelStyle: ThreatLensTypography.bodySmall.copyWith(
        color: isSelected ? ThreatLensColors.deepNavy : ThreatLensColors.textSecondary,
        fontWeight: isSelected ? FontWeight.w700 : FontWeight.normal,
      ),
      side: BorderSide(
        color: isSelected ? ThreatLensColors.primaryGold : ThreatLensColors.border,
      ),
      visualDensity: VisualDensity.compact,
    );
  }
}
