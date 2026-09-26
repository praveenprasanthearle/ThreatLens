import 'package:flutter/material.dart';
import 'threat_lens_colors.dart';
import 'threat_lens_typography.dart';

class ThreatLensTheme {
  // Light Theme ONLY application (Clean Apple / Financial SOC aesthetic)
  static final ThemeData lightTheme = _buildLightTheme();

  // Backward-compatible alias for existing darkTheme callers -> returns lightTheme
  static ThemeData get darkTheme => lightTheme;

  static ThemeData _buildLightTheme() {
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      scaffoldBackgroundColor: ThreatLensColors.background,
      canvasColor: ThreatLensColors.surfaceCanvas,
      primaryColor: ThreatLensColors.primaryGold,
      colorScheme: const ColorScheme.light(
        primary: ThreatLensColors.primaryGold,
        onPrimary: ThreatLensColors.textOnGold,
        secondary: ThreatLensColors.cyberCyan,
        onSecondary: Colors.white,
        surface: ThreatLensColors.surfaceCard,
        onSurface: ThreatLensColors.textPrimary,
        error: ThreatLensColors.severityCritical,
        onError: Colors.white,
      ),
      appBarTheme: AppBarTheme(
        backgroundColor: ThreatLensColors.background,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        centerTitle: false,
        titleTextStyle: ThreatLensTypography.titleLarge.copyWith(color: ThreatLensColors.textPrimary),
        iconTheme: const IconThemeData(color: ThreatLensColors.textPrimary),
      ),
      cardTheme: CardThemeData(
        color: ThreatLensColors.surfaceCard,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(16),
          side: const BorderSide(color: ThreatLensColors.border, width: 1),
        ),
        margin: EdgeInsets.zero,
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: Colors.white.withValues(alpha: 0.9),
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
        hintStyle: ThreatLensTypography.bodyMedium.copyWith(color: ThreatLensColors.textMuted),
        labelStyle: ThreatLensTypography.bodyMedium.copyWith(color: ThreatLensColors.textSecondary),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ThreatLensColors.border),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ThreatLensColors.border),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ThreatLensColors.primaryGold, width: 1.5),
        ),
        errorBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: ThreatLensColors.severityCritical),
        ),
      ),
      elevatedButtonTheme: ElevatedButtonThemeData(
        style: ElevatedButton.styleFrom(
          backgroundColor: ThreatLensColors.primaryGold,
          foregroundColor: ThreatLensColors.textOnGold,
          elevation: 0,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(12),
          ),
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 14),
          textStyle: ThreatLensTypography.titleMedium.copyWith(
            fontWeight: FontWeight.w700,
            color: ThreatLensColors.textOnGold,
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: ThreatLensColors.textPrimary,
          side: const BorderSide(color: ThreatLensColors.border),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(12),
          ),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 14),
          textStyle: ThreatLensTypography.titleMedium.copyWith(
            fontWeight: FontWeight.w600,
          ),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: ThreatLensColors.primaryGold,
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
          textStyle: ThreatLensTypography.bodyMedium.copyWith(fontWeight: FontWeight.w600),
        ),
      ),
      dividerTheme: const DividerThemeData(
        color: ThreatLensColors.border,
        thickness: 1,
        space: 1,
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: ThreatLensColors.surfaceCanvas,
        indicatorColor: ThreatLensColors.goldSubtleBg,
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) {
            return ThreatLensTypography.bodySmall.copyWith(
              color: ThreatLensColors.primaryGold,
              fontWeight: FontWeight.w700,
            );
          }
          return ThreatLensTypography.bodySmall.copyWith(color: ThreatLensColors.textMuted);
        }),
        iconTheme: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) {
            return const IconThemeData(color: ThreatLensColors.primaryGold);
          }
          return const IconThemeData(color: ThreatLensColors.textMuted);
        }),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: ThreatLensColors.surfaceCard,
        elevation: 6,
        shadowColor: const Color(0x1A0F172A),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: const BorderSide(color: ThreatLensColors.border),
        ),
      ),
      snackBarTheme: SnackBarThemeData(
        backgroundColor: ThreatLensColors.deepNavy,
        contentTextStyle: ThreatLensTypography.bodyMedium.copyWith(color: Colors.white),
        behavior: SnackBarBehavior.floating,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
        ),
      ),
      tooltipTheme: TooltipThemeData(
        decoration: BoxDecoration(
          color: ThreatLensColors.deepNavy,
          borderRadius: BorderRadius.circular(8),
        ),
        textStyle: ThreatLensTypography.bodySmall.copyWith(color: Colors.white, fontSize: 11),
      ),
    );
  }
}
