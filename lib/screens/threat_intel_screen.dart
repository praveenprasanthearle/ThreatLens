import 'package:flutter/material.dart';
import '../models/intel_model.dart';
import '../services/intel_service.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../widgets/glass_card.dart';
import '../widgets/severity_badge.dart';
import '../widgets/threat_score_card.dart';

class ThreatIntelScreen extends StatefulWidget {
  const ThreatIntelScreen({super.key});

  @override
  State<ThreatIntelScreen> createState() => _ThreatIntelScreenState();
}

class _ThreatIntelScreenState extends State<ThreatIntelScreen> {
  final IntelService _intelService = IntelService();
  final TextEditingController _queryController = TextEditingController();

  bool _isLoading = false;
  ThreatIntelLookupModel? _lookupResult;
  String? _errorMessage;

  final List<String> _quickSamples = [
    'micros0ft-security-auth.com',
    'pay-pal-verification.net',
    'xn--appl-43d.com',
    '198.51.100.88',
    'secure-login.chase.com.evil-spoof.xyz',
    'microsoft.com',
  ];

  @override
  void initState() {
    super.initState();
    _queryController.text = 'micros0ft-security-auth.com';
    _performLookup('micros0ft-security-auth.com');
  }

  Future<void> _performLookup(String query) async {
    final q = query.trim();
    if (q.isEmpty) return;

    setState(() {
      _isLoading = true;
      _errorMessage = null;
      _lookupResult = null;
    });

    try {
      final res = await _intelService.lookup(q);
      setState(() {
        _lookupResult = res;
        _isLoading = false;
      });
    } catch (e) {
      setState(() {
        _errorMessage = 'Intel lookup failed: ${e.toString().replaceAll('Exception: ', '')}';
        _isLoading = false;
      });
    }
  }

  @override
  void dispose() {
    _queryController.dispose();
    super.dispose();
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
                  Text('Threat Intelligence Matrix', style: ThreatLensTypography.displayMedium),
                  const SizedBox(height: 4),
                  Text('Lookalike Domain, Punycode Homograph & IOC Reputation Engine', style: ThreatLensTypography.bodySmall),
                ],
              ),
            ],
          ),
          const SizedBox(height: 20),

          // Search Card
          GlassCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'INSPECT DOMAIN, IP OR URL IOC',
                  style: ThreatLensTypography.sectionHeader,
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _queryController,
                        style: ThreatLensTypography.monoMedium,
                        decoration: InputDecoration(
                          hintText: 'Enter domain (e.g. micros0ft.com, xn--appl-43d.com, 198.51.100.99)...',
                          prefixIcon: const Icon(Icons.hub_outlined, color: ThreatLensColors.primaryGold, size: 20),
                          filled: true,
                          fillColor: ThreatLensColors.surfaceCanvas,
                          border: OutlineInputBorder(borderRadius: BorderRadius.circular(10), borderSide: const BorderSide(color: ThreatLensColors.border)),
                        ),
                        onSubmitted: (val) => _performLookup(val),
                      ),
                    ),
                    const SizedBox(width: 12),
                    ElevatedButton.icon(
                      onPressed: _isLoading ? null : () => _performLookup(_queryController.text),
                      icon: _isLoading
                          ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2, color: Colors.black))
                          : const Icon(Icons.search_rounded, size: 18),
                      label: Text(_isLoading ? 'QUERYING...' : 'INSPECT IOC'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),

                // Quick Presets
                Row(
                  children: [
                    Text('IOC SAMPLES', style: ThreatLensTypography.sectionHeader),
                    const SizedBox(width: 8),
                    Expanded(
                      child: SingleChildScrollView(
                        scrollDirection: Axis.horizontal,
                        child: Row(
                          children: _quickSamples.map((sample) {
                            return Padding(
                              padding: const EdgeInsets.only(right: 6),
                              child: ActionChip(
                                label: Text(sample, style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10)),
                                backgroundColor: ThreatLensColors.surfaceCanvas,
                                side: const BorderSide(color: ThreatLensColors.borderSubtle),
                                onPressed: () {
                                  _queryController.text = sample;
                                  _performLookup(sample);
                                },
                              ),
                            );
                          }).toList(),
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),

          if (_errorMessage != null) ...[
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: ThreatLensColors.severityCriticalBg,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: ThreatLensColors.severityCriticalBorder),
              ),
              child: Row(
                children: [
                  const Icon(Icons.error_outline_rounded, color: ThreatLensColors.severityCritical, size: 20),
                  const SizedBox(width: 10),
                  Expanded(child: Text(_errorMessage!, style: ThreatLensTypography.bodySmall.copyWith(color: ThreatLensColors.severityCritical))),
                ],
              ),
            ),
            const SizedBox(height: 20),
          ],

          // Results View
          if (_lookupResult != null) ...[
            Text('INTELLIGENCE ASSESSMENT', style: ThreatLensTypography.sectionHeader),
            const SizedBox(height: 12),

            // Main Score & Classification Banner
            GlassCard(
              borderColor: _lookupResult!.riskLevel == 'CRITICAL'
                  ? ThreatLensColors.severityCriticalBorder
                  : (_lookupResult!.riskLevel == 'HIGH' ? ThreatLensColors.severityHighBorder : null),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisAlignment: MainAxisAlignment.spaceBetween,
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            SeverityBadge(severity: _lookupResult!.riskLevel),
                            const SizedBox(width: 10),
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                              decoration: BoxDecoration(
                                color: ThreatLensColors.cyberCyan.withValues(alpha: 0.12),
                                borderRadius: BorderRadius.circular(6),
                                border: Border.all(color: ThreatLensColors.cyberCyan.withValues(alpha: 0.4)),
                              ),
                              child: Text(
                                'TYPE: ${_lookupResult!.queryType}',
                                style: ThreatLensTypography.monoSmall.copyWith(
                                  color: ThreatLensColors.cyberCyan,
                                  fontWeight: FontWeight.bold,
                                  fontSize: 10,
                                ),
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 12),
                        SelectableText(
                          _lookupResult!.normalizedTarget,
                          style: ThreatLensTypography.monoMedium.copyWith(fontSize: 16, fontWeight: FontWeight.bold, color: ThreatLensColors.primaryGold),
                        ),
                        const SizedBox(height: 8),
                        if (_lookupResult!.tags.isNotEmpty)
                          Wrap(
                            spacing: 6,
                            runSpacing: 4,
                            children: _lookupResult!.tags.map((t) {
                              return Container(
                                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                                decoration: BoxDecoration(
                                  color: ThreatLensColors.surfaceCanvas,
                                  borderRadius: BorderRadius.circular(4),
                                  border: Border.all(color: ThreatLensColors.borderSubtle),
                                ),
                                child: Text(t, style: ThreatLensTypography.monoSmall.copyWith(fontSize: 9, color: ThreatLensColors.textMuted)),
                              );
                            }).toList(),
                          ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 16),
                  ThreatScoreGauge(
                    score: _lookupResult!.riskScore,
                    severity: _lookupResult!.riskLevel,
                    size: 85,
                  ),
                ],
              ),
            ),
            const SizedBox(height: 20),

            // Detailed Intelligence Cards Grid
            LayoutBuilder(
              builder: (context, constraints) {
                final isWide = constraints.maxWidth >= 750;
                final lookalike = _lookupResult!.lookalikeAnalysis;
                final punycode = _lookupResult!.punycodeAnalysis;
                final ipIntel = _lookupResult!.ipIntelligence;
                final tld = _lookupResult!.tldReputation;

                return Column(
                  children: [
                    if (isWide) ...[
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Expanded(child: _buildLookalikeCard(lookalike)),
                          const SizedBox(width: 16),
                          Expanded(child: _buildPunycodeCard(punycode)),
                        ],
                      ),
                      const SizedBox(height: 16),
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Expanded(child: _buildIpIntelCard(ipIntel)),
                          const SizedBox(width: 16),
                          Expanded(child: _buildTldReputationCard(tld)),
                        ],
                      ),
                    ] else ...[
                      _buildLookalikeCard(lookalike),
                      const SizedBox(height: 16),
                      _buildPunycodeCard(punycode),
                      const SizedBox(height: 16),
                      _buildIpIntelCard(ipIntel),
                      const SizedBox(height: 16),
                      _buildTldReputationCard(tld),
                    ],
                  ],
                );
              },
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildLookalikeCard(LookalikeResultModel? lookalike) {
    final isDetected = lookalike?.isLookalike == true;
    return GlassCard(
      borderColor: isDetected ? ThreatLensColors.severityHighBorder : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  Icon(
                    Icons.fingerprint_rounded,
                    color: isDetected ? ThreatLensColors.severityHigh : ThreatLensColors.severitySafe,
                    size: 18,
                  ),
                  const SizedBox(width: 8),
                  Text('Brand Lookalike Heuristics', style: ThreatLensTypography.titleMedium.copyWith(fontSize: 14)),
                ],
              ),
              if (isDetected)
                const SeverityBadge(severity: 'HIGH', isCompact: true)
              else
                const SeverityBadge(severity: 'SAFE', isCompact: true),
            ],
          ),
          const SizedBox(height: 12),
          if (isDetected) ...[
            Text('TARGET BRAND: ${lookalike!.targetBrand}', style: ThreatLensTypography.titleMedium.copyWith(color: ThreatLensColors.primaryGold)),
            const SizedBox(height: 4),
            Text('TECHNIQUE: ${lookalike.technique}', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.textMuted)),
            const SizedBox(height: 8),
            Text(lookalike.explanation ?? 'Mimicking enterprise brand identity.', style: ThreatLensTypography.bodySmall),
            const SizedBox(height: 8),
            Text('Similarity Proximity: ${(lookalike.similarityScore * 100).toInt()}% • Levenshtein Distance: ${lookalike.levenshteinDistance ?? 0}', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.cyberCyan)),
          ] else ...[
            Text('No brand typosquatting or homoglyph substitutions detected for protected enterprise entities.', style: ThreatLensTypography.bodySmall),
          ],
        ],
      ),
    );
  }

  Widget _buildPunycodeCard(PunycodeResultModel? punycode) {
    final isDetected = punycode?.isPunycode == true;
    return GlassCard(
      borderColor: isDetected ? ThreatLensColors.severityCriticalBorder : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  Icon(
                    Icons.language_rounded,
                    color: isDetected ? ThreatLensColors.severityCritical : ThreatLensColors.severitySafe,
                    size: 18,
                  ),
                  const SizedBox(width: 8),
                  Text('Punycode / IDN Homographs', style: ThreatLensTypography.titleMedium.copyWith(fontSize: 14)),
                ],
              ),
              if (isDetected)
                const SeverityBadge(severity: 'CRITICAL', isCompact: true)
              else
                const SeverityBadge(severity: 'SAFE', isCompact: true),
            ],
          ),
          const SizedBox(height: 12),
          if (isDetected) ...[
            Text('DECODED UNICODE: ${punycode!.decodedUnicode ?? "N/A"}', style: ThreatLensTypography.titleMedium.copyWith(color: ThreatLensColors.severityCritical)),
            const SizedBox(height: 6),
            Text(punycode.explanation ?? 'Internationalized Domain Name (Punycode) detected.', style: ThreatLensTypography.bodySmall),
            const SizedBox(height: 8),
            Text('Homograph Mixed Scripts: Yes • IDN Obfuscation Active', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.cyberPurple)),
          ] else ...[
            Text('Standard ASCII domain encoding. No Punycode ("xn--") prefix detected.', style: ThreatLensTypography.bodySmall),
          ],
        ],
      ),
    );
  }

  Widget _buildIpIntelCard(IpIntelResultModel? ipIntel) {
    if (ipIntel == null) {
      return GlassCard(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.router_outlined, color: ThreatLensColors.textMuted, size: 18),
                const SizedBox(width: 8),
                Text('IP Telemetry & Routing', style: ThreatLensTypography.titleMedium.copyWith(fontSize: 14)),
              ],
            ),
            const SizedBox(height: 12),
            Text('Query target is a domain name. Resolve via DNS to inspect originating hosting IP.', style: ThreatLensTypography.bodySmall),
          ],
        ),
      );
    }

    return GlassCard(
      borderColor: ipIntel.riskLevel == 'HIGH' ? ThreatLensColors.severityHighBorder : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  const Icon(Icons.router_outlined, color: ThreatLensColors.cyberCyan, size: 18),
                  const SizedBox(width: 8),
                  Text('IP Address Intelligence', style: ThreatLensTypography.titleMedium.copyWith(fontSize: 14)),
                ],
              ),
              SeverityBadge(severity: ipIntel.riskLevel, isCompact: true),
            ],
          ),
          const SizedBox(height: 12),
          Text('IP: ${ipIntel.ip}', style: ThreatLensTypography.monoMedium.copyWith(color: ThreatLensColors.cyberCyan)),
          const SizedBox(height: 4),
          Text('TYPE: ${ipIntel.isPrivate ? "Private RFC 1918" : (ipIntel.isLoopback ? "Loopback" : "Public Routable")}', style: ThreatLensTypography.bodySmall),
          const SizedBox(height: 4),
          Text('ASN: ${ipIntel.asn ?? "N/A"} • Country: ${ipIntel.countryCode ?? "N/A"}', style: ThreatLensTypography.monoSmall.copyWith(fontSize: 10, color: ThreatLensColors.textMuted)),
        ],
      ),
    );
  }

  Widget _buildTldReputationCard(Map<String, dynamic>? tld) {
    final isAbuse = tld?['is_high_abuse'] == true;
    final tldName = tld?['tld'] ?? 'N/A';

    return GlassCard(
      borderColor: isAbuse ? ThreatLensColors.severitySuspiciousBorder : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Row(
                children: [
                  Icon(
                    Icons.public_rounded,
                    color: isAbuse ? ThreatLensColors.severitySuspicious : ThreatLensColors.severitySafe,
                    size: 18,
                  ),
                  const SizedBox(width: 8),
                  Text('TLD Risk Rating', style: ThreatLensTypography.titleMedium.copyWith(fontSize: 14)),
                ],
              ),
              if (isAbuse)
                const SeverityBadge(severity: 'SUSPICIOUS', isCompact: true)
              else
                const SeverityBadge(severity: 'SAFE', isCompact: true),
            ],
          ),
          const SizedBox(height: 12),
          Text('TOP-LEVEL DOMAIN: $tldName', style: ThreatLensTypography.titleMedium),
          const SizedBox(height: 4),
          Text(
            isAbuse
                ? 'High-abuse Top-Level Domain statistically correlated with disposable phishing campaigns and temporary hosting.'
                : 'Standard enterprise TLD with baseline abuse rates.',
            style: ThreatLensTypography.bodySmall,
          ),
        ],
      ),
    );
  }
}
