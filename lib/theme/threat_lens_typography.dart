import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';
import 'threat_lens_colors.dart';

class ThreatLensTypography {
  // Headings (Plus Jakarta Sans - Premium Minimalist & Modern Bold Geometry)
  static TextStyle get displayLarge => GoogleFonts.plusJakartaSans(
        fontSize: 28,
        fontWeight: FontWeight.w700,
        letterSpacing: -0.6,
        color: ThreatLensColors.deepNavy,
      );

  static TextStyle get displayMedium => GoogleFonts.plusJakartaSans(
        fontSize: 22,
        fontWeight: FontWeight.w700,
        letterSpacing: -0.4,
        color: ThreatLensColors.deepNavy,
      );

  static TextStyle get titleLarge => GoogleFonts.plusJakartaSans(
        fontSize: 18,
        fontWeight: FontWeight.w600,
        letterSpacing: -0.2,
        color: ThreatLensColors.deepNavy,
      );

  static TextStyle get titleMedium => GoogleFonts.plusJakartaSans(
        fontSize: 15,
        fontWeight: FontWeight.w600,
        letterSpacing: -0.1,
        color: ThreatLensColors.deepNavy,
      );

  static TextStyle get titleSmall => GoogleFonts.plusJakartaSans(
        fontSize: 13,
        fontWeight: FontWeight.w600,
        letterSpacing: 0.1,
        color: ThreatLensColors.deepNavy,
      );

  // Section & Category labels (Sans-Serif - Elegant, NOT Monospace)
  static TextStyle get sectionHeader => GoogleFonts.plusJakartaSans(
        fontSize: 11,
        fontWeight: FontWeight.w700,
        letterSpacing: 0.8,
        color: ThreatLensColors.textMuted,
      );

  static TextStyle get labelMedium => GoogleFonts.inter(
        fontSize: 12,
        fontWeight: FontWeight.w600,
        color: ThreatLensColors.textSecondary,
      );

  static TextStyle get labelSmall => GoogleFonts.inter(
        fontSize: 11,
        fontWeight: FontWeight.w500,
        color: ThreatLensColors.textMuted,
      );

  // Body text (Inter - Modern Crisp Corporate Sans-Serif)
  static TextStyle get bodyLarge => GoogleFonts.inter(
        fontSize: 15,
        fontWeight: FontWeight.w400,
        color: ThreatLensColors.textPrimary,
        height: 1.5,
      );

  static TextStyle get bodyMedium => GoogleFonts.inter(
        fontSize: 13.5,
        fontWeight: FontWeight.w400,
        color: ThreatLensColors.textSecondary,
        height: 1.45,
      );

  static TextStyle get bodySmall => GoogleFonts.inter(
        fontSize: 12,
        fontWeight: FontWeight.w400,
        color: ThreatLensColors.textMuted,
        height: 1.4,
      );

  // Monospace (Forensic Technical Values ONLY: Hashes, IPs, Domains, Message-IDs)
  static TextStyle get monoLarge => GoogleFonts.jetBrainsMono(
        fontSize: 13,
        fontWeight: FontWeight.w500,
        color: ThreatLensColors.cyberCyan,
      );

  static TextStyle get monoMedium => GoogleFonts.jetBrainsMono(
        fontSize: 12,
        fontWeight: FontWeight.w500,
        color: ThreatLensColors.textPrimary,
      );

  static TextStyle get monoSmall => GoogleFonts.jetBrainsMono(
        fontSize: 11,
        fontWeight: FontWeight.w400,
        color: ThreatLensColors.textSecondary,
      );

  // Threat score display (Clean Bold Sans-Serif)
  static TextStyle get scoreDisplay => GoogleFonts.plusJakartaSans(
        fontSize: 34,
        fontWeight: FontWeight.w800,
        letterSpacing: -1,
        color: ThreatLensColors.deepNavy,
      );

  // Badge text (Clean Sans-Serif)
  static TextStyle get badgeText => GoogleFonts.plusJakartaSans(
        fontSize: 11,
        fontWeight: FontWeight.w700,
        letterSpacing: 0.3,
      );
}
