import 'finding_model.dart';

class QuickScanResultModel {
  final String scanId;
  final String scanType;
  final String sha256Hash;
  final int threatScore;
  final String severity;
  final double confidence;
  final String classification;
  final List<String> attackTypes;
  final List<FindingModel> findings;
  final String summary;
  final Map<String, dynamic> parsedEvidence;

  const QuickScanResultModel({
    required this.scanId,
    required this.scanType,
    required this.sha256Hash,
    required this.threatScore,
    required this.severity,
    required this.confidence,
    required this.classification,
    required this.attackTypes,
    required this.findings,
    required this.summary,
    required this.parsedEvidence,
  });

  factory QuickScanResultModel.fromJson(Map<String, dynamic> json) {
    return QuickScanResultModel(
      scanId: json['scan_id'] ?? '',
      scanType: json['scan_type'] ?? 'EML',
      sha256Hash: json['sha256_hash'] ?? '',
      threatScore: (json['threat_score'] as num?)?.toInt() ?? 0,
      severity: json['severity'] ?? 'SAFE',
      confidence: (json['confidence'] as num?)?.toDouble() ?? 0.0,
      classification: json['classification'] ?? 'PENDING',
      attackTypes: (json['attack_types'] as List<dynamic>?)?.map((e) => e.toString()).toList() ?? [],
      findings: (json['findings'] as List<dynamic>?)?.map((f) => FindingModel.fromJson(f)).toList() ?? [],
      summary: json['summary'] ?? '',
      parsedEvidence: json['parsed_evidence'] as Map<String, dynamic>? ?? {},
    );
  }
}

class MitreMappingModel {
  final String techniqueId;
  final String techniqueName;
  final String tactic;
  final String description;

  const MitreMappingModel({
    required this.techniqueId,
    required this.techniqueName,
    required this.tactic,
    required this.description,
  });

  factory MitreMappingModel.fromJson(Map<String, dynamic> json) {
    return MitreMappingModel(
      techniqueId: json['technique_id'] ?? '',
      techniqueName: json['technique_name'] ?? '',
      tactic: json['tactic'] ?? '',
      description: json['description'] ?? '',
    );
  }
}

class RemediationPlanModel {
  final String priority;
  final String action;
  final String target;
  final String rationale;

  const RemediationPlanModel({
    required this.priority,
    required this.action,
    required this.target,
    required this.rationale,
  });

  factory RemediationPlanModel.fromJson(Map<String, dynamic> json) {
    return RemediationPlanModel(
      priority: json['priority'] ?? 'MEDIUM',
      action: json['action'] ?? '',
      target: json['target'] ?? '',
      rationale: json['rationale'] ?? '',
    );
  }
}

class IncidentReportModel {
  final String investigationId;
  final String title;
  final DateTime generatedAt;
  final String investigator;
  final String status;
  final int threatScore;
  final String severity;
  final double confidence;
  final String classification;
  final List<String> attackTypes;
  final String summary;
  final int evidenceCount;
  final int findingsCount;
  final List<Map<String, String>> cryptographicHashes;
  final List<FindingModel> findings;
  final List<MitreMappingModel> mitreMappings;
  final List<RemediationPlanModel> remediationPlan;

  const IncidentReportModel({
    required this.investigationId,
    required this.title,
    required this.generatedAt,
    required this.investigator,
    required this.status,
    required this.threatScore,
    required this.severity,
    required this.confidence,
    required this.classification,
    required this.attackTypes,
    required this.summary,
    required this.evidenceCount,
    required this.findingsCount,
    required this.cryptographicHashes,
    required this.findings,
    required this.mitreMappings,
    required this.remediationPlan,
  });

  factory IncidentReportModel.fromJson(Map<String, dynamic> json) {
    final hashesRaw = json['cryptographic_hashes'] as List<dynamic>? ?? [];
    final List<Map<String, String>> hashes = hashesRaw.map((item) {
      final map = item as Map<String, dynamic>;
      return map.map((k, v) => MapEntry(k, v.toString()));
    }).toList();

    return IncidentReportModel(
      investigationId: json['investigation_id'] ?? '',
      title: json['title'] ?? '',
      generatedAt: json['generated_at'] != null ? DateTime.parse(json['generated_at']) : DateTime.now(),
      investigator: json['investigator'] ?? 'Analyst',
      status: json['status'] ?? 'OPEN',
      threatScore: (json['threat_score'] as num?)?.toInt() ?? 0,
      severity: json['severity'] ?? 'SAFE',
      confidence: (json['confidence'] as num?)?.toDouble() ?? 0.0,
      classification: json['classification'] ?? 'SAFE',
      attackTypes: (json['attack_types'] as List<dynamic>?)?.map((e) => e.toString()).toList() ?? [],
      summary: json['summary'] ?? '',
      evidenceCount: (json['evidence_count'] as num?)?.toInt() ?? 0,
      findingsCount: (json['findings_count'] as num?)?.toInt() ?? 0,
      cryptographicHashes: hashes,
      findings: (json['findings'] as List<dynamic>?)?.map((f) => FindingModel.fromJson(f)).toList() ?? [],
      mitreMappings: (json['mitre_mappings'] as List<dynamic>?)?.map((m) => MitreMappingModel.fromJson(m)).toList() ?? [],
      remediationPlan: (json['remediation_plan'] as List<dynamic>?)?.map((r) => RemediationPlanModel.fromJson(r)).toList() ?? [],
    );
  }
}
