class InvestigationModel {
  final String id;
  final String title;
  final String userId;
  final String status;
  final int threatScore;
  final String severity;
  final double confidence;
  final String classification;
  final List<String> attackTypes;
  final String? summary;
  final int evidenceCount;
  final int findingsCount;
  final DateTime createdAt;
  final DateTime updatedAt;

  const InvestigationModel({
    required this.id,
    required this.title,
    required this.userId,
    required this.status,
    required this.threatScore,
    required this.severity,
    required this.confidence,
    required this.classification,
    required this.attackTypes,
    this.summary,
    required this.evidenceCount,
    required this.findingsCount,
    required this.createdAt,
    required this.updatedAt,
  });

  factory InvestigationModel.fromJson(Map<String, dynamic> json) {
    return InvestigationModel(
      id: json['id'] ?? '',
      title: json['title'] ?? '',
      userId: json['user_id'] ?? '',
      status: json['status'] ?? 'OPEN',
      threatScore: (json['threat_score'] as num?)?.toInt() ?? 0,
      severity: json['severity'] ?? 'SAFE',
      confidence: (json['confidence'] as num?)?.toDouble() ?? 0.0,
      classification: json['classification'] ?? 'PENDING',
      attackTypes: (json['attack_types'] as List<dynamic>?)?.map((e) => e.toString()).toList() ?? [],
      summary: json['summary'],
      evidenceCount: (json['evidence_count'] as num?)?.toInt() ?? 0,
      findingsCount: (json['findings_count'] as num?)?.toInt() ?? 0,
      createdAt: json['created_at'] != null ? DateTime.parse(json['created_at']) : DateTime.now(),
      updatedAt: json['updated_at'] != null ? DateTime.parse(json['updated_at']) : DateTime.now(),
    );
  }

  Map<String, dynamic> toJson() {
    return {
      'id': id,
      'title': title,
      'user_id': userId,
      'status': status,
      'threat_score': threatScore,
      'severity': severity,
      'confidence': confidence,
      'classification': classification,
      'attack_types': attackTypes,
      'summary': summary,
      'evidence_count': evidenceCount,
      'findings_count': findingsCount,
      'created_at': createdAt.toIso8601String(),
      'updated_at': updatedAt.toIso8601String(),
    };
  }
}
