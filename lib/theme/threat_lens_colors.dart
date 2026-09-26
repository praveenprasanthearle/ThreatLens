import 'package:flutter/material.dart';

class ThreatLensColors {
  // Backgrounds & Surface (Premium Light Theme - F4F6F8)
  static const Color background = Color(0xFFF4F6F8);
  static const Color backgroundLight = Color(0xFFF8FAFC);
  static const Color surfaceCanvas = Color(0xFFFFFFFF);
  static const Color surfaceCard = Color(0xFFFFFFFF);
  static const Color surfaceElevated = Color(0xFFF1F5F9);
  
  // Layered Glass Surfaces
  static const Color surfaceGlass = Color(0xDCFFFFFF); // 86% opaque white for crisp text + blur
  static const Color surfaceGlassSubtle = Color(0xA6FFFFFF); // 65% opaque
  static const Color surfaceGlassStrong = Color(0xF2FFFFFF); // 95% opaque
  
  // Borders
  static const Color border = Color(0xFFE2E8F0);
  static const Color borderSubtle = Color(0xFFF1F5F9);
  static const Color borderHighlight = Color(0xFFCBD5E1);
  static const Color borderGlass = Color(0x80FFFFFF);

  // Primary Cyber Accent (Warm Champagne / Metallic Gold)
  static const Color primaryGold = Color(0xFFB38F4D);
  static const Color goldLight = Color(0xFFC5A873);
  static const Color goldDark = Color(0xFF8F6E30);
  static const Color goldGlow = Color(0x1AB38F4D);
  static const Color goldSubtleBg = Color(0x14B38F4D);
  static const Color goldSubtleBorder = Color(0x33B38F4D);

  // Secondary Accents (Navy & Slate Blue)
  static const Color deepNavy = Color(0xFF0F172A);
  static const Color slateNavy = Color(0xFF1E293B);
  static const Color slateBlue = Color(0xFF334155);
  static const Color cyberCyan = Color(0xFF0284C7);
  static const Color cyberIndigo = Color(0xFF4F46E5);
  static const Color cyberPurple = Color(0xFF7C3AED);

  // Threat Severity Colors (Adjusted for Light Theme contrast)
  static const Color severityCritical = Color(0xFFDC2626);
  static const Color severityCriticalBg = Color(0xFFFEE2E2);
  static const Color severityCriticalBorder = Color(0xFFFCA5A5);

  static const Color severityHigh = Color(0xFFEA580C);
  static const Color severityHighBg = Color(0xFFFFEDD5);
  static const Color severityHighBorder = Color(0xFFFED7AA);

  static const Color severitySuspicious = Color(0xFFD97706);
  static const Color severitySuspiciousBg = Color(0xFFFEF3C7);
  static const Color severitySuspiciousBorder = Color(0xFFFDE68A);

  static const Color severityLow = Color(0xFF2563EB);
  static const Color severityLowBg = Color(0xFFDBEAFE);
  static const Color severityLowBorder = Color(0xFFBFDBFE);

  static const Color severitySafe = Color(0xFF16A34A);
  static const Color severitySafeBg = Color(0xFFDCFCE7);
  static const Color severitySafeBorder = Color(0xFFBBF7D0);

  static const Color severityInfo = Color(0xFF475569);
  static const Color severityInfoBg = Color(0xFFF1F5F9);

  // Typography (Deep Navy & Slate)
  static const Color textPrimary = Color(0xFF0F172A);
  static const Color textSecondary = Color(0xFF334155);
  static const Color textMuted = Color(0xFF64748B);
  static const Color textSubtle = Color(0xFF94A3B8);
  static const Color textOnGold = Color(0xFFFFFFFF);

  // Helper method to get color by severity string
  static Color getSeverityColor(String severity) {
    switch (severity.toUpperCase()) {
      case 'CRITICAL':
        return severityCritical;
      case 'HIGH':
        return severityHigh;
      case 'SUSPICIOUS':
      case 'MEDIUM':
        return severitySuspicious;
      case 'LOW':
        return severityLow;
      case 'SAFE':
        return severitySafe;
      default:
        return severityInfo;
    }
  }

  static Color getSeverityBg(String severity) {
    switch (severity.toUpperCase()) {
      case 'CRITICAL':
        return severityCriticalBg;
      case 'HIGH':
        return severityHighBg;
      case 'SUSPICIOUS':
      case 'MEDIUM':
        return severitySuspiciousBg;
      case 'LOW':
        return severityLowBg;
      case 'SAFE':
        return severitySafeBg;
      default:
        return severityInfoBg;
    }
  }

  static Color getSeverityBorder(String severity) {
    switch (severity.toUpperCase()) {
      case 'CRITICAL':
        return severityCriticalBorder;
      case 'HIGH':
        return severityHighBorder;
      case 'SUSPICIOUS':
      case 'MEDIUM':
        return severitySuspiciousBorder;
      case 'LOW':
        return severityLowBorder;
      case 'SAFE':
        return severitySafeBorder;
      default:
        return border;
    }
  }
}
