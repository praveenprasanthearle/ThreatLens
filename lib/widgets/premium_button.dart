import 'package:flutter/material.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';

enum ButtonVariant { primary, secondary, outline, danger }

class PremiumButton extends StatelessWidget {
  final String label;
  final VoidCallback? onPressed;
  final IconData? icon;
  final bool isLoading;
  final ButtonVariant variant;
  final double? width;
  final double height;

  const PremiumButton({
    super.key,
    required this.label,
    this.onPressed,
    this.icon,
    this.isLoading = false,
    this.variant = ButtonVariant.primary,
    this.width,
    this.height = 48,
  });

  @override
  Widget build(BuildContext context) {
    Color bgColor;
    Color fgColor;
    BorderSide? borderSide;

    switch (variant) {
      case ButtonVariant.primary:
        bgColor = ThreatLensColors.primaryGold;
        fgColor = ThreatLensColors.textOnGold;
        borderSide = null;
        break;
      case ButtonVariant.secondary:
        bgColor = ThreatLensColors.surfaceElevated;
        fgColor = ThreatLensColors.textPrimary;
        borderSide = const BorderSide(color: ThreatLensColors.border);
        break;
      case ButtonVariant.outline:
        bgColor = Colors.transparent;
        fgColor = ThreatLensColors.primaryGold;
        borderSide = const BorderSide(color: ThreatLensColors.primaryGold, width: 1.2);
        break;
      case ButtonVariant.danger:
        bgColor = ThreatLensColors.severityCriticalBg;
        fgColor = ThreatLensColors.severityCritical;
        borderSide = const BorderSide(color: ThreatLensColors.severityCriticalBorder);
        break;
    }

    final buttonContent = Row(
      mainAxisSize: MainAxisSize.min,
      mainAxisAlignment: MainAxisAlignment.center,
      children: [
        if (isLoading) ...[
          SizedBox(
            width: 18,
            height: 18,
            child: CircularProgressIndicator(
              strokeWidth: 2,
              valueColor: AlwaysStoppedAnimation<Color>(fgColor),
            ),
          ),
          const SizedBox(width: 10),
        ] else if (icon != null) ...[
          Icon(icon, size: 18, color: fgColor),
          const SizedBox(width: 8),
        ],
        Text(
          label,
          style: ThreatLensTypography.titleMedium.copyWith(
            color: fgColor,
            fontWeight: FontWeight.w600,
            fontSize: 14,
          ),
        ),
      ],
    );

    return SizedBox(
      width: width,
      height: height,
      child: Material(
        color: onPressed == null || isLoading ? bgColor.withValues(alpha: 0.5) : bgColor,
        borderRadius: BorderRadius.circular(10),
        shape: borderSide != null
            ? RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(10),
                side: borderSide,
              )
            : null,
        child: InkWell(
          onTap: isLoading ? null : onPressed,
          borderRadius: BorderRadius.circular(10),
          hoverColor: Colors.white.withValues(alpha: 0.08),
          splashColor: Colors.white.withValues(alpha: 0.15),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 18),
            child: buttonContent,
          ),
        ),
      ),
    );
  }
}
