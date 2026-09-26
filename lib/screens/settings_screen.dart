import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import '../config/api_config.dart';
import '../providers/auth_provider.dart';
import '../services/api_client.dart';
import '../services/storage_service.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/glass_card.dart';
import '../widgets/premium_button.dart';

class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key});

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  final StorageService _storageService = StorageService();
  final ApiClient _apiClient = ApiClient();

  // Preferences State
  bool _waveformEnabled = true;
  int _autoRefreshInterval = 30;
  bool _soundAlertsEnabled = false;
  bool _passiveQuishingEnabled = true;
  bool _prefsLoaded = false;

  // Diagnostic Health Probe State
  bool _isProbingHealth = false;
  Map<String, dynamic>? _healthProbeResult;
  int? _probeLatencyMs;
  String? _probeError;

  @override
  void initState() {
    super.initState();
    _loadPreferences();
  }

  Future<void> _loadPreferences() async {
    final waveform = await _storageService.getWaveformEnabled();
    final autoRefresh = await _storageService.getAutoRefreshInterval();
    final sound = await _storageService.getSoundAlertsEnabled();
    final quishing = await _storageService.getPassiveQuishingEnabled();

    if (mounted) {
      setState(() {
        _waveformEnabled = waveform;
        _autoRefreshInterval = autoRefresh;
        _soundAlertsEnabled = sound;
        _passiveQuishingEnabled = quishing;
        _prefsLoaded = true;
      });
    }
  }

  Future<void> _updateWaveform(bool val) async {
    setState(() => _waveformEnabled = val);
    await _storageService.setWaveformEnabled(val);
    _showSavedToast('Waveform animations ${val ? "enabled" : "disabled"}');
  }

  Future<void> _updateAutoRefresh(int val) async {
    setState(() => _autoRefreshInterval = val);
    await _storageService.setAutoRefreshInterval(val);
    _showSavedToast('Telemetry auto-refresh interval set to ${val == 0 ? "Off" : "${val}s"}');
  }

  Future<void> _updateSoundAlerts(bool val) async {
    setState(() => _soundAlertsEnabled = val);
    await _storageService.setSoundAlertsEnabled(val);
    _showSavedToast('Sound alerts ${val ? "enabled" : "disabled"}');
  }

  Future<void> _updatePassiveQuishing(bool val) async {
    setState(() => _passiveQuishingEnabled = val);
    await _storageService.setPassiveQuishingEnabled(val);
    _showSavedToast('Passive QR/Quishing engine ${val ? "activated" : "deactivated"}');
  }

  void _showSavedToast(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).clearSnackBars();
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Row(
          children: [
            const Icon(Icons.check_circle_rounded, color: ThreatLensColors.severityLow, size: 16),
            const SizedBox(width: 8),
            Text(msg, style: ThreatLensTypography.bodySmall.copyWith(color: Colors.white)),
          ],
        ),
        backgroundColor: ThreatLensColors.deepNavy,
        duration: const Duration(seconds: 2),
        behavior: SnackBarBehavior.floating,
      ),
    );
  }

  Future<void> _runHealthProbe() async {
    setState(() {
      _isProbingHealth = true;
      _probeError = null;
      _healthProbeResult = null;
      _probeLatencyMs = null;
    });

    final stopwatch = Stopwatch()..start();
    try {
      final res = await _apiClient.get('${ApiConfig.baseUrl}/health', includeAuth: false);
      stopwatch.stop();
      if (mounted) {
        setState(() {
          _isProbingHealth = false;
          _healthProbeResult = res is Map<String, dynamic> ? res : {'response': res.toString()};
          _probeLatencyMs = stopwatch.elapsedMilliseconds;
        });
      }
    } catch (e) {
      stopwatch.stop();
      if (mounted) {
        setState(() {
          _isProbingHealth = false;
          _probeError = e.toString();
          _probeLatencyMs = stopwatch.elapsedMilliseconds;
        });
      }
    }
  }

  Future<void> _confirmClearCache() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: Colors.white,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
        title: Row(
          children: const [
            Icon(Icons.warning_amber_rounded, color: ThreatLensColors.severityHigh),
            SizedBox(width: 8),
            Text('Clear Local Session Cache?'),
          ],
        ),
        content: const Text(
          'This will purge locally cached analyst tokens and workspace configuration. You will need to sign in again to re-authenticate.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            style: ElevatedButton.styleFrom(
              backgroundColor: ThreatLensColors.severityCritical,
              foregroundColor: Colors.white,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Purge Cache & Sign Out'),
          ),
        ],
      ),
    );

    if (confirmed == true && mounted) {
      await _storageService.clearAll();
      if (mounted) {
        context.read<AuthProvider>().logout();
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final authProvider = context.watch<AuthProvider>();
    final user = authProvider.currentUser;

    return SingleChildScrollView(
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('System & Privacy Settings', style: ThreatLensTypography.displayMedium),
          const SizedBox(height: 4),
          Text('Platform Configuration & Compliance Controls', style: ThreatLensTypography.bodySmall),
          const SizedBox(height: 24),

          // Analyst Profile Card
          GlassCard(
            child: Row(
              children: [
                Container(
                  width: 52,
                  height: 52,
                  decoration: BoxDecoration(
                    color: ThreatLensColors.primaryGold.withValues(alpha: 0.15),
                    borderRadius: BorderRadius.circular(14),
                    border: Border.all(color: ThreatLensColors.primaryGold.withValues(alpha: 0.4)),
                  ),
                  child: const Center(
                    child: Icon(Icons.security_rounded, color: ThreatLensColors.primaryGold, size: 28),
                  ),
                ),
                const SizedBox(width: 16),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(user?.fullName ?? 'Lead Forensic Analyst', style: ThreatLensTypography.titleLarge),
                      const SizedBox(height: 2),
                      Text(user?.email ?? 'analyst@threatlens.sec', style: ThreatLensTypography.bodyMedium),
                      const SizedBox(height: 4),
                      Row(
                        children: [
                          Container(
                            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                            decoration: BoxDecoration(
                              color: ThreatLensColors.primaryGold.withValues(alpha: 0.12),
                              borderRadius: BorderRadius.circular(4),
                              border: Border.all(color: ThreatLensColors.primaryGold.withValues(alpha: 0.3)),
                            ),
                            child: Text(
                              (user?.role ?? 'analyst').toUpperCase(),
                              style: ThreatLensTypography.monoSmall.copyWith(
                                fontSize: 10,
                                fontWeight: FontWeight.w700,
                                color: ThreatLensColors.primaryGold,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Text(
                            'SESSION ID: ${user?.id ?? "active"}',
                            style: ThreatLensTypography.monoSmall.copyWith(
                              fontSize: 10,
                              color: ThreatLensColors.textMuted,
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 20),

          // Analyst Preferences Card
          GlassCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('ANALYST WORKSPACE PREFERENCES', style: ThreatLensTypography.sectionHeader),
                const SizedBox(height: 14),

                // Waveform animations toggle
                SwitchListTile.adaptive(
                  contentPadding: EdgeInsets.zero,
                  activeThumbColor: ThreatLensColors.primaryGold,
                  title: Text('Waveform & Realtime Telemetry Pulse', style: ThreatLensTypography.bodyLarge),
                  subtitle: Text(
                    'Enables live micro-animations on telemetry graphs and scanner status indicators',
                    style: ThreatLensTypography.bodySmall,
                  ),
                  value: _waveformEnabled,
                  onChanged: _prefsLoaded ? _updateWaveform : null,
                ),
                const Divider(height: 20),

                // Sound alerts toggle
                SwitchListTile.adaptive(
                  contentPadding: EdgeInsets.zero,
                  activeThumbColor: ThreatLensColors.primaryGold,
                  title: Text('Critical Severity Sound Alerts', style: ThreatLensTypography.bodyLarge),
                  subtitle: Text(
                    'Play auditory chime when incoming scans detect Critical Phishing or Quishing payloads',
                    style: ThreatLensTypography.bodySmall,
                  ),
                  value: _soundAlertsEnabled,
                  onChanged: _prefsLoaded ? _updateSoundAlerts : null,
                ),
                const Divider(height: 20),

                // Passive Quishing Inspection toggle
                SwitchListTile.adaptive(
                  contentPadding: EdgeInsets.zero,
                  activeThumbColor: ThreatLensColors.primaryGold,
                  title: Text('Passive QR / Quishing Inspection', style: ThreatLensTypography.bodyLarge),
                  subtitle: Text(
                    'Automatically extract and decode embedded QR image attachments during ingestion',
                    style: ThreatLensTypography.bodySmall,
                  ),
                  value: _passiveQuishingEnabled,
                  onChanged: _prefsLoaded ? _updatePassiveQuishing : null,
                ),
                const Divider(height: 20),

                // Auto-refresh interval dropdown
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text('Live Threat Telemetry Auto-Refresh', style: ThreatLensTypography.bodyLarge),
                          const SizedBox(height: 2),
                          Text(
                            'Polling frequency for dashboard metrics and active investigations',
                            style: ThreatLensTypography.bodySmall,
                          ),
                        ],
                      ),
                    ),
                    DropdownButton<int>(
                      value: _autoRefreshInterval,
                      dropdownColor: ThreatLensColors.surfaceCard,
                      style: ThreatLensTypography.titleMedium.copyWith(
                        color: ThreatLensColors.deepNavy,
                        fontWeight: FontWeight.w600,
                      ),
                      underline: const SizedBox(),
                      items: const [
                        DropdownMenuItem(value: 0, child: Text('Off (Manual)')),
                        DropdownMenuItem(value: 15, child: Text('Every 15s')),
                        DropdownMenuItem(value: 30, child: Text('Every 30s')),
                        DropdownMenuItem(value: 60, child: Text('Every 60s')),
                      ],
                      onChanged: _prefsLoaded ? (val) => val != null ? _updateAutoRefresh(val) : null : null,
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 20),

          // Diagnostic Health Probe Card
          GlassCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisAlignment: MainAxisAlignment.spaceBetween,
                  children: [
                    Text('BACKEND DIAGNOSTICS & CONNECTIVITY PROBE', style: ThreatLensTypography.sectionHeader),
                    ElevatedButton.icon(
                      onPressed: _isProbingHealth ? null : _runHealthProbe,
                      icon: _isProbingHealth
                          ? const SizedBox(
                              width: 14,
                              height: 14,
                              child: CircularProgressIndicator(strokeWidth: 2, color: Colors.white),
                            )
                          : const Icon(Icons.network_check_rounded, size: 16),
                      label: Text(_isProbingHealth ? 'Probing...' : 'Probe /health'),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: ThreatLensColors.deepNavy,
                        foregroundColor: Colors.white,
                        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
                        textStyle: ThreatLensTypography.bodySmall.copyWith(fontWeight: FontWeight.w700),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Text(
                  'Performs real-time latency measurement and validates database connectivity against the FastAPI microservice.',
                  style: ThreatLensTypography.bodySmall,
                ),
                if (_healthProbeResult != null || _probeError != null) ...[
                  const SizedBox(height: 14),
                  Container(
                    padding: const EdgeInsets.all(14),
                    decoration: BoxDecoration(
                      color: _probeError == null
                          ? ThreatLensColors.severityLowBg
                          : ThreatLensColors.severityCriticalBg,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: _probeError == null
                            ? ThreatLensColors.severityLowBorder
                            : ThreatLensColors.severityCriticalBorder,
                      ),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Icon(
                              _probeError == null ? Icons.check_circle_rounded : Icons.error_outline_rounded,
                              size: 18,
                              color: _probeError == null
                                  ? ThreatLensColors.severityLow
                                  : ThreatLensColors.severityCritical,
                            ),
                            const SizedBox(width: 8),
                            Text(
                              _probeError == null
                                  ? 'PROBE SUCCESSFUL — 200 OK (${_probeLatencyMs}ms)'
                                  : 'PROBE FAILED (${_probeLatencyMs ?? 0}ms)',
                              style: ThreatLensTypography.monoSmall.copyWith(
                                fontWeight: FontWeight.w700,
                                color: _probeError == null
                                    ? ThreatLensColors.severityLow
                                    : ThreatLensColors.severityCritical,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 8),
                        if (_healthProbeResult != null) ...[
                          Text(
                            'Status: ${_healthProbeResult!["status"] ?? "ok"} • Service: ${_healthProbeResult!["service"] ?? "ThreatLens API"}',
                            style: ThreatLensTypography.bodySmall.copyWith(
                              fontWeight: FontWeight.w600,
                              color: ThreatLensColors.deepNavy,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            'Database: ${_healthProbeResult!["database"] ?? "connected"} (${_healthProbeResult!["database_mode"] ?? "mode"})',
                            style: ThreatLensTypography.monoSmall.copyWith(
                              fontSize: 11,
                              color: ThreatLensColors.textMuted,
                            ),
                          ),
                        ],
                        if (_probeError != null) ...[
                          Text(
                            _probeError!,
                            style: ThreatLensTypography.bodySmall.copyWith(
                              color: ThreatLensColors.severityCritical,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 20),

          // Connectivity & Threat Engine Status
          GlassCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('ENGINE & INFRASTRUCTURE CONFIGURATION', style: ThreatLensTypography.sectionHeader),
                const SizedBox(height: 14),
                _buildConfigRow('Backend API Endpoint', ApiConfig.baseUrl),
                const Divider(height: 20),
                _buildConfigRow('Database Engine', 'MongoDB Reactive Motor (with in-memory fallback)'),
                const Divider(height: 20),
                _buildConfigRow('Threat Engine Mode', 'Deterministic Multi-Layer Scoring + Passive Heuristics'),
                const Divider(height: 20),
                _buildConfigRow('Session Security', 'JWT HS256 / HMAC-SHA256 Token Verification'),
                const Divider(height: 20),
                _buildConfigRow('Email Delivery Mode', 'SMTP STARTTLS (with Dev Console Fallback)'),
              ],
            ),
          ),
          const SizedBox(height: 20),

          // Privacy & Compliance Notice
          GlassCard(
            borderColor: ThreatLensColors.primaryGold.withValues(alpha: 0.3),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.privacy_tip_outlined, color: ThreatLensColors.primaryGold, size: 20),
                    const SizedBox(width: 10),
                    Text(
                      'FORENSIC DATA PRIVACY & COMPLIANCE',
                      style: ThreatLensTypography.sectionHeader.copyWith(
                        color: ThreatLensColors.primaryGold,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Text(
                  'Submitted email artifacts (.eml, .msg), header dumps, and URLs often contain sensitive corporate communications and personally identifiable information (PII). '
                  'ThreatLens adheres to zero-unnecessary-retention principles: all raw headers and extracted payload data are cryptographically bound to explicit investigation containers and can be purged on demand.',
                  style: ThreatLensTypography.bodySmall.copyWith(height: 1.5),
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),

          // Maintenance & Actions
          Row(
            children: [
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: _confirmClearCache,
                  icon: const Icon(Icons.delete_sweep_outlined, size: 18, color: ThreatLensColors.severityCritical),
                  label: const Text('PURGE LOCAL CACHE'),
                  style: OutlinedButton.styleFrom(
                    foregroundColor: ThreatLensColors.severityCritical,
                    side: const BorderSide(color: ThreatLensColors.severityCriticalBorder),
                    padding: const EdgeInsets.symmetric(vertical: 14),
                  ),
                ),
              ),
              const SizedBox(width: 16),
              Expanded(
                child: PremiumButton(
                  label: 'SIGN OUT SESSION',
                  variant: ButtonVariant.danger,
                  icon: Icons.logout_rounded,
                  onPressed: () {
                    authProvider.logout();
                  },
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildConfigRow(String title, String value) {
    return Row(
      mainAxisAlignment: MainAxisAlignment.spaceBetween,
      children: [
        Text(title, style: ThreatLensTypography.bodyMedium),
        Text(
          value,
          style: ThreatLensTypography.monoSmall.copyWith(
            color: ThreatLensColors.cyberCyan,
            fontSize: 11,
          ),
        ),
      ],
    );
  }
}
