class FindingModel {
  final String id;
  final String investigationId;
  final String type;
  final String severity;
  final double confidence;
  final String evidence;
  final String explanation;
  final String source;
  final DateTime timestamp;
  final List<String> relatedIndicators;

  const FindingModel({
    required this.id,
    required this.investigationId,
    required this.type,
    required this.severity,
    required this.confidence,
    required this.evidence,
    required this.explanation,
    required this.source,
    required this.timestamp,
    required this.relatedIndicators,
  });

  factory FindingModel.fromJson(Map<String, dynamic> json) {
    return FindingModel(
      id: json['id'] ?? '',
      investigationId: json['investigation_id'] ?? '',
      type: json['type'] ?? '',
      severity: json['severity'] ?? 'INFO',
      confidence: (json['confidence'] as num?)?.toDouble() ?? 0.0,
      evidence: json['evidence'] ?? '',
      explanation: json['explanation'] ?? '',
      source: json['source'] ?? '',
      timestamp: json['timestamp'] != null ? DateTime.parse(json['timestamp']) : DateTime.now(),
      relatedIndicators: (json['related_indicators'] as List<dynamic>?)?.map((e) => e.toString()).toList() ?? [],
    );
  }

  String get category {
    final t = type.toUpperCase();
    if (t.contains('QUISH') || t.contains('QR_')) {
      return 'QR / Quishing';
    }
    if (t.contains('ATTACHMENT') || t.contains('MACRO') || t.contains('EXTENSION') || t.contains('EMBEDDED_OBJECT')) {
      return 'Attachment Analysis';
    }
    if (t.contains('SPF') || t.contains('DKIM') || t.contains('DMARC') || t.contains('AUTHENTICATION')) {
      return 'Authentication';
    }
    if (t.contains('REDIRECT') || t.contains('SHORTENER') || t.contains('DISPLAY_HREF') || t.contains('ENCODED_URL') || t.contains('IP_BASED') || t.contains('SUSPICIOUS_TLD') || t.contains('USERINFO')) {
      return 'URL & Redirects';
    }
    if (t.contains('LOOKALIKE') || t.contains('SUBDOMAIN') || t.contains('HOMOGLYPH') || t.contains('PUNYCODE')) {
      return 'Domain & Lookalikes';
    }
    if (t.contains('IMPERSONATION') || t.contains('BEC') || t.contains('SPOOFING') || t.contains('PAYMENT_REQUEST') || t.contains('WIRE') || t.contains('REPLY_TO') || t.contains('RETURN_PATH') || t.contains('SECRECY') || t.contains('AUTHORITY')) {
      return 'BEC / Impersonation';
    }
    if (t.contains('CREDENTIAL') || t.contains('SUSPENSION') || t.contains('URGENCY')) {
      return 'Content & Lures';
    }
    return 'General Forensic';
  }

  int get scoreContribution {
    final sev = severity.toUpperCase();
    double base = 0.0;
    if (sev == 'CRITICAL') {
      base = 85.0;
    } else if (sev == 'HIGH') {
      base = 65.0;
    } else if (sev == 'MEDIUM') {
      base = 35.0;
    } else if (sev == 'LOW') {
      base = 15.0;
    }
    return (base * confidence.clamp(0.1, 1.0)).round();
  }
}
