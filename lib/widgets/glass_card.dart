import 'dart:ui' as ui;
import 'package:flutter/material.dart';
import '../theme/threat_lens_colors.dart';

class GlassCard extends StatefulWidget {
  final Widget child;
  final EdgeInsetsGeometry padding;
  final VoidCallback? onTap;
  final Color? borderColor;
  final Color? backgroundColor;
  final double borderRadius;

  const GlassCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(20),
    this.onTap,
    this.borderColor,
    this.backgroundColor,
    this.borderRadius = 16,
  });

  @override
  State<GlassCard> createState() => _GlassCardState();
}

class _GlassCardState extends State<GlassCard> {
  bool _isHovered = false;

  @override
  Widget build(BuildContext context) {
    final hasTap = widget.onTap != null;

    // Subtle, elegant micro-hover animation
    final double scale = _isHovered && hasTap ? 1.008 : 1.0;
    final double translateY = _isHovered && hasTap ? -2.0 : 0.0;

    // Dynamic border color: subtle champagne gold tint on hover for interactive cards
    final Color defaultBorderColor = widget.borderColor ?? ThreatLensColors.border;
    final Color activeBorderColor = (_isHovered && hasTap)
        ? ThreatLensColors.primaryGold.withValues(alpha: 0.55)
        : defaultBorderColor;

    // Default translucent white glass background
    final Color defaultBgColor = widget.backgroundColor ?? ThreatLensColors.surfaceGlass;

    // Multi-layered soft drop shadows
    final List<BoxShadow> shadows = [
      BoxShadow(
        color: const Color(0xFF0F172A).withValues(alpha: (_isHovered && hasTap) ? 0.08 : 0.04),
        blurRadius: (_isHovered && hasTap) ? 20.0 : 14.0,
        spreadRadius: 0,
        offset: Offset(0, (_isHovered && hasTap) ? 6.0 : 3.0),
      ),
      BoxShadow(
        color: Colors.white.withValues(alpha: 0.7),
        blurRadius: 1,
        spreadRadius: 0,
        offset: const Offset(0, 1),
      ),
    ];

    Widget cardContent = AnimatedContainer(
      duration: const Duration(milliseconds: 180),
      curve: Curves.easeOutCubic,
      transform: Matrix4.identity()
        ..translateByDouble(0.0, translateY, 0.0, 1.0)
        ..scaleByDouble(scale, scale, 1.0, 1.0),
      transformAlignment: Alignment.center,
      padding: widget.padding,
      decoration: BoxDecoration(
        color: defaultBgColor,
        borderRadius: BorderRadius.circular(widget.borderRadius),
        border: Border.all(
          color: activeBorderColor,
          width: 1,
        ),
        boxShadow: shadows,
      ),
      child: widget.child,
    );

    // Frosted glass effect with backdrop blur
    Widget glassWidget = ClipRRect(
      borderRadius: BorderRadius.circular(widget.borderRadius),
      child: BackdropFilter(
        filter: ui.ImageFilter.blur(sigmaX: 12.0, sigmaY: 12.0),
        child: cardContent,
      ),
    );

    if (hasTap) {
      return MouseRegion(
        onEnter: (_) => setState(() => _isHovered = true),
        onExit: (_) => setState(() => _isHovered = false),
        cursor: SystemMouseCursors.click,
        child: GestureDetector(
          onTap: widget.onTap,
          child: glassWidget,
        ),
      );
    }

    return glassWidget;
  }
}
