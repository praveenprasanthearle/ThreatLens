import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';
import 'package:threatlens/models/evidence_detail_model.dart';
import 'package:threatlens/providers/auth_provider.dart';
import 'package:threatlens/providers/dashboard_provider.dart';
import 'package:threatlens/providers/navigation_provider.dart';
import 'package:threatlens/screens/auth_screen.dart';
import 'package:threatlens/widgets/threat_score_card.dart';
import 'package:threatlens/widgets/severity_badge.dart';
import 'package:threatlens/widgets/evidence_card.dart';
import 'package:threatlens/widgets/received_hop_chain_widget.dart';
import 'package:threatlens/theme/threat_lens_theme.dart';
import 'package:threatlens/theme/threat_lens_colors.dart';
import 'package:threatlens/widgets/pulsing_status_dot.dart';
import 'package:threatlens/widgets/telemetry_waveform_widget.dart';
import 'package:threatlens/widgets/ambient_background.dart';
import 'package:threatlens/widgets/threat_activity_chart.dart';
import 'package:threatlens/models/dashboard_stats_model.dart';
import 'package:threatlens/screens/main_shell.dart';
import 'package:threatlens/widgets/profile_details_dialog.dart';
import 'package:threatlens/utils/validators.dart';
import 'package:threatlens/services/storage_service.dart';
import 'package:threatlens/widgets/security_alerts_dialog.dart';
import 'package:threatlens/config/api_config.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  testWidgets('Renders AuthScreen with ThreatLens branding and forms', (WidgetTester tester) async {
    await tester.pumpWidget(
      MultiProvider(
        providers: [
          ChangeNotifierProvider(create: (_) => AuthProvider()),
          ChangeNotifierProvider(create: (_) => DashboardProvider()),
          ChangeNotifierProvider(create: (_) => NavigationProvider()),
        ],
        child: MaterialApp(
          theme: ThreatLensTheme.darkTheme,
          home: const AuthScreen(),
        ),
      ),
    );

    expect(find.text('THREATLENS'), findsOneWidget);
    expect(find.text('Analyst Sign In'), findsOneWidget);
    expect(find.text('Register Analyst'), findsOneWidget);
    expect(find.text('SECURE SIGN IN'), findsOneWidget);
  });

  testWidgets('Renders ThreatScoreCard with correct score and confidence', (WidgetTester tester) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: ThreatLensTheme.darkTheme,
        home: const Scaffold(
          body: ThreatScoreCard(
            threatScore: 87,
            severity: 'CRITICAL',
            confidence: 0.94,
            classification: 'PHISHING',
          ),
        ),
      ),
    );

    expect(find.text('THREAT EVALUATION'), findsOneWidget);
    expect(find.text('87'), findsOneWidget);
    expect(find.text('RISK SCORE'), findsOneWidget);
    expect(find.text('DETECTION CONFIDENCE'), findsOneWidget);
    expect(find.text('PHISHING'), findsOneWidget);
    expect(find.text('CRITICAL'), findsOneWidget);
    expect(find.text('94%'), findsOneWidget);
  });

  testWidgets('Renders SeverityBadge across all risk tiers', (WidgetTester tester) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: ThreatLensTheme.darkTheme,
        home: const Scaffold(
          body: Column(
            children: [
              SeverityBadge(severity: 'SAFE'),
              SeverityBadge(severity: 'LOW'),
              SeverityBadge(severity: 'SUSPICIOUS'),
              SeverityBadge(severity: 'HIGH'),
              SeverityBadge(severity: 'CRITICAL'),
            ],
          ),
        ),
      ),
    );

    expect(find.text('SAFE'), findsOneWidget);
    expect(find.text('LOW'), findsOneWidget);
    expect(find.text('SUSPICIOUS'), findsOneWidget);
    expect(find.text('HIGH'), findsOneWidget);
    expect(find.text('CRITICAL'), findsOneWidget);
  });

  testWidgets('Renders EvidenceCard with filename, type, and SHA-256', (WidgetTester tester) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: ThreatLensTheme.darkTheme,
        home: const Scaffold(
          body: EvidenceCard(
            evidenceType: 'EML',
            filename: 'phishing_sample.eml',
            fileSize: 4096,
            sha256Hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            status: 'PARSED',
          ),
        ),
      ),
    );

    expect(find.text('phishing_sample.eml'), findsOneWidget);
    expect(find.text('PARSED'), findsOneWidget);
    expect(find.textContaining('4.0 KB'), findsOneWidget);
    expect(find.text('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'), findsOneWidget);
  });

  testWidgets('Renders ReceivedHopChainWidget with parsed hops', (WidgetTester tester) async {
    final hops = [
      const ReceivedHopModel(
        hopNumber: 1,
        fromHost: 'mail-relay.trusted-corp.com',
        byHost: 'mx.company.internal',
        protocol: 'ESMTPS',
        ip: '198.51.100.10',
        timestamp: 'Thu, 27 Aug 2026 10:15:01 +0000',
        rawHop: 'from mail-relay.trusted-corp.com by mx.company.internal',
      ),
    ];

    await tester.pumpWidget(
      MaterialApp(
        theme: ThreatLensTheme.darkTheme,
        home: Scaffold(
          body: ReceivedHopChainWidget(hops: hops),
        ),
      ),
    );

    expect(find.text('FORENSIC RECEIVED HOP CHAIN'), findsOneWidget);
    expect(find.text('1 Hops Detected'), findsOneWidget);
    expect(find.text('From: mail-relay.trusted-corp.com'), findsOneWidget);
    expect(find.text('198.51.100.10'), findsOneWidget);
  });

  testWidgets('Renders ThreatScoreGauge with circular score display', (WidgetTester tester) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: ThreatLensTheme.darkTheme,
        home: const Scaffold(
          body: ThreatScoreGauge(
            score: 72,
            severity: 'HIGH',
            size: 90,
          ),
        ),
      ),
    );

    expect(find.text('72'), findsOneWidget);
    expect(find.text('/ 100'), findsOneWidget);
  });

  test('ThreatLensTheme provides light theme with F4F6F8 background', () {
    expect(ThreatLensColors.background, const Color(0xFFF4F6F8));
    final theme = ThreatLensTheme.lightTheme;
    expect(theme.brightness, Brightness.light);
    expect(theme.scaffoldBackgroundColor, const Color(0xFFF4F6F8));
    expect(theme.appBarTheme.backgroundColor, const Color(0xFFF4F6F8));
    expect(ThreatLensTheme.darkTheme, equals(ThreatLensTheme.lightTheme));
  });

  testWidgets('Renders PulsingStatusDot with subtle status dot', (WidgetTester tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: PulsingStatusDot(
            size: 6,
            color: ThreatLensColors.severitySafe,
          ),
        ),
      ),
    );

    expect(find.byType(PulsingStatusDot), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 100));
  });

  testWidgets('Renders TelemetryWaveformWidget with monitoring text', (WidgetTester tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: TelemetryWaveformWidget(),
        ),
      ),
    );

    expect(find.text('Monitoring incoming data...'), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 200));
  });

  testWidgets('Renders AmbientBackground with content and ambient layer', (WidgetTester tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: AmbientBackground(
            child: Text('Forensic Workspace Content'),
          ),
        ),
      ),
    );

    expect(find.text('Forensic Workspace Content'), findsOneWidget);
    expect(find.byType(AmbientBackground), findsOneWidget);
    await tester.pump(const Duration(milliseconds: 200));
  });

  testWidgets('Renders ThreatActivityChart and completes entrance animation', (WidgetTester tester) async {
    final activity = [
      ThreatActivityModel(
        date: 'Mon',
        threatsCount: 2,
        cleanCount: 5,
      ),
      ThreatActivityModel(
        date: 'Tue',
        threatsCount: 0,
        cleanCount: 8,
      ),
    ];

    await tester.pumpWidget(
      MaterialApp(
        theme: ThreatLensTheme.lightTheme,
        home: Scaffold(
          body: ThreatActivityChart(activity: activity),
        ),
      ),
    );

    expect(find.text('WEEKLY SCAN ACTIVITY'), findsOneWidget);
    expect(find.text('Mon'), findsOneWidget);
    expect(find.text('Tue'), findsOneWidget);

    // Forward pump past the 1000ms animation duration to test full completion
    await tester.pump(const Duration(milliseconds: 1100));
  });

  testWidgets('MainShell renders SOC Analyst profile bar, opens profile details dialog, and closes', (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1440, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    await tester.pumpWidget(
      MultiProvider(
        providers: [
          ChangeNotifierProvider(create: (_) => AuthProvider()),
          ChangeNotifierProvider(create: (_) => DashboardProvider()),
          ChangeNotifierProvider(create: (_) => NavigationProvider()),
        ],
        child: MaterialApp(
          theme: ThreatLensTheme.lightTheme,
          home: const MainShell(),
        ),
      ),
    );

    // Let initial build settle
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));

    // 1. MainShell renders the SOC Analyst profile bar
    expect(find.byKey(const Key('sidebar_profile_bar')), findsOneWidget);
    expect(find.text('SOC Analyst'), findsWidgets);
    expect(find.text('Security Operations'), findsWidgets);

    // 2. Tap/click the profile bar
    await tester.tap(find.byKey(const Key('sidebar_profile_bar')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));

    // 3. Profile details panel/dialog appears
    expect(find.byType(ProfileDetailsDialog), findsOneWidget);

    // 4. Verify expected existing profile text is visible
    expect(find.text('Analyst Profile & Session'), findsOneWidget);
    expect(find.text('ACCOUNT & SESSION DETAILS'), findsOneWidget);
    expect(find.text('Security Operations'), findsWidgets);
    expect(find.byKey(const Key('profile_dialog_sign_out_button')), findsOneWidget);

    // 5. Close the panel
    await tester.tap(find.byKey(const Key('profile_dialog_close_button')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));

    // 6. Verify it disappears
    expect(find.byType(ProfileDetailsDialog), findsNothing);
  });

  group('Validators — RFC 5322 & Security Controls', () {
    test('Strict RFC 5322 email validation rejects malformed patterns', () {
      final invalidEmails = [
        'abc',
        'abc@',
        'abc@gmail',
        '@gmail.com',
        'test@',
        'test..test@gmail.com',
        'plainaddress',
        r'#@%^%#$@#$@#.com',
        '@example.com',
        'Joe Smith <email@example.com>',
        'email.example.com',
        'email@example@example.com',
        '.email@example.com',
        'email.@example.com',
        'email..email@example.com',
      ];

      for (final email in invalidEmails) {
        final res = Validators.validateEmail(email);
        expect(res, isNotNull, reason: 'Expected "$email" to be rejected as invalid email');
      }
    });

    test('Strict RFC 5322 email validation accepts valid corporate addresses', () {
      final validEmails = [
        'analyst.praveen@threatlens.sec',
        'security@enterprise.corp',
        'john.doe+soc@sub.domain.org',
        'user_123@threatlens.io',
        'test.email@example.com',
      ];

      for (final email in validEmails) {
        final res = Validators.validateEmail(email);
        expect(res, isNull, reason: 'Expected "$email" to be accepted as valid email');
      }
    });

    test('Password validation enforces min 6 characters', () {
      expect(Validators.validatePassword(null), isNotNull);
      expect(Validators.validatePassword(''), isNotNull);
      expect(Validators.validatePassword('12345'), isNotNull);
      expect(Validators.validatePassword('123456'), isNull);
      expect(Validators.validatePassword('SecurePassword123!'), isNull);
    });

    test('OTP validation enforces exact 6 numeric digits', () {
      expect(Validators.validateOtp(null), isNotNull);
      expect(Validators.validateOtp(''), isNotNull);
      expect(Validators.validateOtp('12345'), isNotNull);
      expect(Validators.validateOtp('1234567'), isNotNull);
      expect(Validators.validateOtp('abcdef'), isNotNull);
      expect(Validators.validateOtp('12a456'), isNotNull);
      expect(Validators.validateOtp('123456'), isNull);
      expect(Validators.validateOtp('000000'), isNull);
    });
  });

  group('StorageService — Persistent Preferences', () {
    setUp(() {
      SharedPreferences.setMockInitialValues({});
    });

    test('get and set waveform preference', () async {
      final storage = StorageService();
      expect(await storage.getWaveformEnabled(), true);
      await storage.setWaveformEnabled(false);
      expect(await storage.getWaveformEnabled(), false);
    });

    test('get and set auto refresh interval', () async {
      final storage = StorageService();
      expect(await storage.getAutoRefreshInterval(), 30);
      await storage.setAutoRefreshInterval(60);
      expect(await storage.getAutoRefreshInterval(), 60);
    });

    test('get and set sound alerts and passive quishing', () async {
      final storage = StorageService();
      expect(await storage.getSoundAlertsEnabled(), false);
      await storage.setSoundAlertsEnabled(true);
      expect(await storage.getSoundAlertsEnabled(), true);

      expect(await storage.getPassiveQuishingEnabled(), true);
      await storage.setPassiveQuishingEnabled(false);
      expect(await storage.getPassiveQuishingEnabled(), false);
    });
  });

  testWidgets('SecurityAlertsDialog renders threat notifications and closes', (WidgetTester tester) async {
    await tester.pumpWidget(
      MultiProvider(
        providers: [
          ChangeNotifierProvider(create: (_) => NavigationProvider()),
        ],
        child: const MaterialApp(
          home: Scaffold(
            body: SecurityAlertsDialog(),
          ),
        ),
      ),
    );

    expect(find.text('Security Alerts & Telemetry'), findsOneWidget);
    expect(find.text('Active Quishing & QR Harvesting Defense'), findsOneWidget);
    expect(find.text('DMARC Strict Enforcement Active'), findsOneWidget);
    expect(find.text('View All Cases'), findsOneWidget);
    expect(find.text('Acknowledge'), findsOneWidget);
  });

  group('ApiConfig Tests', () {
    test('ApiConfig.baseUrl resolves to non-empty endpoint URL', () {
      final baseUrl = ApiConfig.baseUrl;
      expect(baseUrl.isNotEmpty, true);
      expect(baseUrl.startsWith('http'), true);
    });
  });
}


