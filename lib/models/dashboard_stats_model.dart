import 'investigation_model.dart';

class SecurityOverviewModel {
  final int emailsAnalyzed;
  final int threatsDetected;
  final int criticalThreats;
  final int openInvestigations;

  const SecurityOverviewModel({
    this.emailsAnalyzed = 0,
    this.threatsDetected = 0,
    this.criticalThreats = 0,
    this.openInvestigations = 0,
  });

  factory SecurityOverviewModel.fromJson(Map<String, dynamic> json) {
    return SecurityOverviewModel(
      emailsAnalyzed: (json['emails_analyzed'] as num?)?.toInt() ?? 0,
      threatsDetected: (json['threats_detected'] as num?)?.toInt() ?? 0,
      criticalThreats: (json['critical_threats'] as num?)?.toInt() ?? 0,
      openInvestigations: (json['open_investigations'] as num?)?.toInt() ?? 0,
    );
  }
}

class ThreatDistributionModel {
  final String category;
  final int count;
  final double percentage;

  const ThreatDistributionModel({
    required this.category,
    required this.count,
    required this.percentage,
  });

  factory ThreatDistributionModel.fromJson(Map<String, dynamic> json) {
    return ThreatDistributionModel(
      category: json['category'] ?? 'SAFE',
      count: (json['count'] as num?)?.toInt() ?? 0,
      percentage: (json['percentage'] as num?)?.toDouble() ?? 0.0,
    );
  }
}

class ThreatActivityModel {
  final String date;
  final int threatsCount;
  final int cleanCount;

  const ThreatActivityModel({
    required this.date,
    required this.threatsCount,
    required this.cleanCount,
  });

  factory ThreatActivityModel.fromJson(Map<String, dynamic> json) {
    return ThreatActivityModel(
      date: json['date'] ?? '',
      threatsCount: (json['threats_count'] as num?)?.toInt() ?? 0,
      cleanCount: (json['clean_count'] as num?)?.toInt() ?? 0,
    );
  }
}

class DashboardStatsModel {
  final SecurityOverviewModel overview;
  final List<ThreatDistributionModel> distribution;
  final List<ThreatActivityModel> activity;
  final List<InvestigationModel> recentInvestigations;

  const DashboardStatsModel({
    required this.overview,
    required this.distribution,
    required this.activity,
    required this.recentInvestigations,
  });

  factory DashboardStatsModel.fromJson(Map<String, dynamic> json) {
    return DashboardStatsModel(
      overview: SecurityOverviewModel.fromJson(json['overview'] ?? {}),
      distribution: (json['distribution'] as List<dynamic>?)
              ?.map((e) => ThreatDistributionModel.fromJson(e))
              .toList() ??
          [],
      activity: (json['activity'] as List<dynamic>?)
              ?.map((e) => ThreatActivityModel.fromJson(e))
              .toList() ??
          [],
      recentInvestigations: (json['recent_investigations'] as List<dynamic>?)
              ?.map((e) => InvestigationModel.fromJson(e))
              .toList() ??
          [],
    );
  }
}
