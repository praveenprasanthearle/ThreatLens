import 'dart:io' show Platform;
import 'package:flutter/foundation.dart' show kIsWeb;

class ApiConfig {
  /// Configurable production/staging API base URL passed via:
  /// `--dart-define=API_BASE_URL=https://api.yourdomain.com`
  static const String _configuredBaseUrl = String.fromEnvironment('API_BASE_URL', defaultValue: '');

  /// Base API URL dynamically resolving based on configuration and target platform
  static String get baseUrl {
    if (_configuredBaseUrl.isNotEmpty) {
      return _configuredBaseUrl;
    }
    if (kIsWeb) {
      return 'http://127.0.0.1:8000';
    }
    try {
      if (Platform.isAndroid) {
        // Android Emulator loopback alias
        return 'http://10.0.2.2:8000';
      }
    } catch (_) {
      // Fallback for environments where Platform is unavailable
    }
    return 'http://127.0.0.1:8000';
  }

  static const String apiPrefix = '/api';

  // Auth endpoints
  static String get registerUrl => '$baseUrl$apiPrefix/auth/register';
  static String get loginUrl => '$baseUrl$apiPrefix/auth/login';
  static String get refreshUrl => '$baseUrl$apiPrefix/auth/refresh';
  static String get meUrl => '$baseUrl$apiPrefix/auth/me';
  static String get logoutUrl => '$baseUrl$apiPrefix/auth/logout';
  static String get otpRequestUrl => '$baseUrl$apiPrefix/auth/otp/request';
  static String get otpVerifyUrl => '$baseUrl$apiPrefix/auth/otp/verify';

  // Dashboard endpoints
  static String get dashboardStatsUrl => '$baseUrl$apiPrefix/dashboard/stats';

  // Investigation endpoints
  static String get investigationsUrl => '$baseUrl$apiPrefix/investigations';
  static String investigationDetailUrl(String id) => '$baseUrl$apiPrefix/investigations/$id';
  static String investigationAnalyzeUrl(String id) => '$baseUrl$apiPrefix/investigations/$id/analyze';
  static String investigationFindingsUrl(String id) => '$baseUrl$apiPrefix/investigations/$id/findings';
  static String investigationReportUrl(String id) => '$baseUrl$apiPrefix/investigations/$id/report';

  // Scanner endpoints
  static String get scannerQuickScanUrl => '$baseUrl$apiPrefix/scanner/quick-scan';
  static String get scannerUploadUrl => '$baseUrl$apiPrefix/scanner/quick-scan/upload';
  static String get scannerPromoteUrl => '$baseUrl$apiPrefix/scanner/promote';

  // Threat Intel endpoints
  static String threatIntelLookupUrl(String query) => '$baseUrl$apiPrefix/intel/lookup?query=${Uri.encodeComponent(query)}';

  // Health endpoint
  static String get healthUrl => '$baseUrl/health';
}
