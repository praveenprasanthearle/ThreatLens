class LookalikeResultModel {
  final bool isLookalike;
  final String? targetBrand;
  final String? technique;
  final double similarityScore;
  final int? levenshteinDistance;
  final String? explanation;

  const LookalikeResultModel({
    required this.isLookalike,
    this.targetBrand,
    this.technique,
    this.similarityScore = 0.0,
    this.levenshteinDistance,
    this.explanation,
  });

  factory LookalikeResultModel.fromJson(Map<String, dynamic> json) {
    return LookalikeResultModel(
      isLookalike: json['is_lookalike'] == true,
      targetBrand: json['target_brand'],
      technique: json['technique'],
      similarityScore: (json['similarity_score'] as num?)?.toDouble() ?? 0.0,
      levenshteinDistance: (json['levenshtein_distance'] as num?)?.toInt(),
      explanation: json['explanation'],
    );
  }
}

class PunycodeResultModel {
  final bool isPunycode;
  final String originalDomain;
  final String? decodedUnicode;
  final bool hasMixedScripts;
  final String? explanation;

  const PunycodeResultModel({
    required this.isPunycode,
    required this.originalDomain,
    this.decodedUnicode,
    this.hasMixedScripts = false,
    this.explanation,
  });

  factory PunycodeResultModel.fromJson(Map<String, dynamic> json) {
    return PunycodeResultModel(
      isPunycode: json['is_punycode'] == true,
      originalDomain: json['original_domain'] ?? '',
      decodedUnicode: json['decoded_unicode'],
      hasMixedScripts: json['has_mixed_scripts'] == true,
      explanation: json['explanation'],
    );
  }
}

class IpIntelResultModel {
  final String ip;
  final bool isPrivate;
  final bool isLoopback;
  final String? asn;
  final String? organization;
  final String? countryCode;
  final String riskLevel;

  const IpIntelResultModel({
    required this.ip,
    required this.isPrivate,
    required this.isLoopback,
    this.asn,
    this.organization,
    this.countryCode,
    required this.riskLevel,
  });

  factory IpIntelResultModel.fromJson(Map<String, dynamic> json) {
    return IpIntelResultModel(
      ip: json['ip'] ?? '',
      isPrivate: json['is_private'] == true,
      isLoopback: json['is_loopback'] == true,
      asn: json['asn'],
      organization: json['organization'],
      countryCode: json['country_code'],
      riskLevel: json['risk_level'] ?? 'LOW',
    );
  }
}

class ThreatIntelLookupModel {
  final String query;
  final String queryType;
  final String normalizedTarget;
  final int riskScore;
  final String riskLevel;
  final LookalikeResultModel? lookalikeAnalysis;
  final PunycodeResultModel? punycodeAnalysis;
  final IpIntelResultModel? ipIntelligence;
  final Map<String, dynamic>? tldReputation;
  final List<String> indicators;
  final List<String> tags;

  const ThreatIntelLookupModel({
    required this.query,
    required this.queryType,
    required this.normalizedTarget,
    required this.riskScore,
    required this.riskLevel,
    this.lookalikeAnalysis,
    this.punycodeAnalysis,
    this.ipIntelligence,
    this.tldReputation,
    required this.indicators,
    required this.tags,
  });

  factory ThreatIntelLookupModel.fromJson(Map<String, dynamic> json) {
    return ThreatIntelLookupModel(
      query: json['query'] ?? '',
      queryType: json['query_type'] ?? 'DOMAIN',
      normalizedTarget: json['normalized_target'] ?? '',
      riskScore: (json['risk_score'] as num?)?.toInt() ?? 0,
      riskLevel: json['risk_level'] ?? 'SAFE',
      lookalikeAnalysis: json['lookalike_analysis'] != null
          ? LookalikeResultModel.fromJson(json['lookalike_analysis'])
          : null,
      punycodeAnalysis: json['punycode_analysis'] != null
          ? PunycodeResultModel.fromJson(json['punycode_analysis'])
          : null,
      ipIntelligence: json['ip_intelligence'] != null
          ? IpIntelResultModel.fromJson(json['ip_intelligence'])
          : null,
      tldReputation: json['tld_reputation'] as Map<String, dynamic>?,
      indicators: (json['indicators'] as List<dynamic>?)?.map((e) => e.toString()).toList() ?? [],
      tags: (json['tags'] as List<dynamic>?)?.map((e) => e.toString()).toList() ?? [],
    );
  }
}
