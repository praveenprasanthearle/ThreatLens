import 'package:flutter/material.dart';
import '../models/dashboard_stats_model.dart';
import '../models/investigation_model.dart';
import '../services/dashboard_service.dart';
import '../services/investigation_service.dart';

class DashboardProvider extends ChangeNotifier {
  final DashboardService _dashboardService;
  final InvestigationService _investigationService;

  bool _isLoading = false;
  String? _errorMessage;
  DashboardStatsModel? _stats;
  bool _isDemoData = false;

  DashboardProvider({
    DashboardService? dashboardService,
    InvestigationService? investigationService,
  })  : _dashboardService = dashboardService ?? DashboardService(),
        _investigationService = investigationService ?? InvestigationService();

  bool get isLoading => _isLoading;
  String? get errorMessage => _errorMessage;
  DashboardStatsModel? get stats => _stats;
  bool get isDemoData => _isDemoData;

  Future<void> fetchDashboardStats() async {
    if (_isDemoData) return; // Keep demo dataset if explicitly loaded
    _isLoading = true;
    _errorMessage = null;
    notifyListeners();

    try {
      _stats = await _dashboardService.getStats();
    } catch (e) {
      _errorMessage = 'Could not load security dashboard metrics.';
    } finally {
      _isLoading = false;
      notifyListeners();
    }
  }

  void loadDemoDataset() {
    _isDemoData = true;
    final now = DateTime.now();

    final demoInvestigations = [
      InvestigationModel(
        id: 'INV-2026-0001',
        title: 'Benign Corporate Email with Valid DKIM/SPF',
        userId: 'USER-001',
        status: 'CLOSED',
        threatScore: 0,
        severity: 'SAFE',
        confidence: 0.98,
        classification: 'SAFE',
        attackTypes: ['Legitimate Authentication'],
        summary: 'Verified authentic corporate communications. All DKIM, SPF, and DMARC alignments passed cleanly.',
        evidenceCount: 1,
        findingsCount: 2,
        createdAt: now.subtract(const Duration(hours: 1)),
        updatedAt: now.subtract(const Duration(minutes: 50)),
      ),
      InvestigationModel(
        id: 'INV-2026-0002',
        title: 'QR Code Quishing Threat',
        userId: 'USER-001',
        status: 'OPEN',
        threatScore: 100,
        severity: 'CRITICAL',
        confidence: 0.94,
        classification: 'PHISHING',
        attackTypes: ['Quishing', 'SPF Forgery', 'DMARC Failure'],
        summary: 'Embedded QR code decodes to suspicious credential harvesting gateway with forged envelope headers.',
        evidenceCount: 1,
        findingsCount: 5,
        createdAt: now.subtract(const Duration(hours: 3)),
        updatedAt: now.subtract(const Duration(hours: 2)),
      ),
      InvestigationModel(
        id: 'INV-2026-0003',
        title: 'Weaponized Macro Attachment Infiltration',
        userId: 'USER-001',
        status: 'IN_PROGRESS',
        threatScore: 100,
        severity: 'CRITICAL',
        confidence: 0.92,
        classification: 'MALWARE',
        attackTypes: ['Macro Document', 'Wire Fraud Lure'],
        summary: 'MIME body carries an obfuscated .docm payload attempting VBA macro script detonation under financial lure.',
        evidenceCount: 1,
        findingsCount: 7,
        createdAt: now.subtract(const Duration(hours: 5)),
        updatedAt: now.subtract(const Duration(hours: 4)),
      ),
      InvestigationModel(
        id: 'INV-2026-0004',
        title: 'CEO Wire Transfer & BEC Impersonation',
        userId: 'USER-001',
        status: 'OPEN',
        threatScore: 100,
        severity: 'CRITICAL',
        confidence: 0.91,
        classification: 'BEC',
        attackTypes: ['Executive Spoofing', 'Secrecy Pressure', 'Payment Diversion'],
        summary: 'Executive leadership impersonation demanding confidential settlement funds transfer with Reply-To redirect.',
        evidenceCount: 1,
        findingsCount: 9,
        createdAt: now.subtract(const Duration(hours: 8)),
        updatedAt: now.subtract(const Duration(hours: 7)),
      ),
      InvestigationModel(
        id: 'INV-2026-0005',
        title: 'Subdomain Brand Masquerade Spoofing',
        userId: 'USER-001',
        status: 'OPEN',
        threatScore: 100,
        severity: 'CRITICAL',
        confidence: 0.91,
        classification: 'PHISHING',
        attackTypes: ['Subdomain Masquerade', 'High-Abuse TLD'],
        summary: 'Attack infrastructure mimics corporate login via microsoft.com.auth-service.xyz with invalid DKIM keys.',
        evidenceCount: 1,
        findingsCount: 6,
        createdAt: now.subtract(const Duration(hours: 12)),
        updatedAt: now.subtract(const Duration(hours: 11)),
      ),
      InvestigationModel(
        id: 'INV-2026-0006',
        title: 'Deprecated Weak DKIM Key Authentication',
        userId: 'USER-001',
        status: 'INVESTIGATING',
        threatScore: 30,
        severity: 'LOW',
        confidence: 0.85,
        classification: 'LOW',
        attackTypes: ['Weak Cryptographic Key (RSA-512)'],
        summary: 'Sender domain signed message using deprecated 512-bit RSA signature susceptible to factorization forgery.',
        evidenceCount: 1,
        findingsCount: 2,
        createdAt: now.subtract(const Duration(hours: 24)),
        updatedAt: now.subtract(const Duration(hours: 23)),
      ),
    ];

    final demoDistribution = [
      const ThreatDistributionModel(category: 'CRITICAL', count: 4, percentage: 40.0),
      const ThreatDistributionModel(category: 'HIGH', count: 1, percentage: 10.0),
      const ThreatDistributionModel(category: 'SUSPICIOUS', count: 2, percentage: 20.0),
      const ThreatDistributionModel(category: 'LOW', count: 1, percentage: 10.0),
      const ThreatDistributionModel(category: 'SAFE', count: 2, percentage: 20.0),
    ];

    final demoActivity = [
      const ThreatActivityModel(date: '10 Sep', threatsCount: 2, cleanCount: 28),
      const ThreatActivityModel(date: '11 Sep', threatsCount: 4, cleanCount: 35),
      const ThreatActivityModel(date: '12 Sep', threatsCount: 1, cleanCount: 30),
      const ThreatActivityModel(date: '13 Sep', threatsCount: 5, cleanCount: 42),
      const ThreatActivityModel(date: '14 Sep', threatsCount: 3, cleanCount: 38),
      const ThreatActivityModel(date: '15 Sep', threatsCount: 6, cleanCount: 45),
      const ThreatActivityModel(date: '16 Sep', threatsCount: 4, cleanCount: 32),
    ];

    _stats = DashboardStatsModel(
      overview: const SecurityOverviewModel(
        emailsAnalyzed: 247,
        threatsDetected: 18,
        criticalThreats: 4,
        openInvestigations: 6,
      ),
      distribution: demoDistribution,
      activity: demoActivity,
      recentInvestigations: demoInvestigations,
    );

    notifyListeners();
  }

  void resetToLiveTelemetry() {
    _isDemoData = false;
    fetchDashboardStats();
  }

  Future<bool> createNewInvestigation(String title, String? summary) async {
    try {
      await _investigationService.createInvestigation(title: title, summary: summary);
      await fetchDashboardStats();
      return true;
    } catch (e) {
      return false;
    }
  }
}
