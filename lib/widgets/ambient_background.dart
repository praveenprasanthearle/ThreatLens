import 'dart:math' as math;
import 'package:flutter/material.dart';
import '../theme/threat_lens_colors.dart';

class AmbientBackground extends StatefulWidget {
  final Widget child;

  const AmbientBackground({super.key, required this.child});

  @override
  State<AmbientBackground> createState() => _AmbientBackgroundState();
}

class _AmbientBackgroundState extends State<AmbientBackground>
    with SingleTickerProviderStateMixin {
  late AnimationController _controller;
  late Animation<double> _animation;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(seconds: 16),
    )..repeat(reverse: true);

    _animation = CurvedAnimation(
      parent: _controller,
      curve: Curves.easeInOutSine,
    );
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final disableAnimations = MediaQuery.maybeOf(context)?.disableAnimations ?? false;

    return Container(
      color: ThreatLensColors.background,
      child: Stack(
        children: [
          // Ambient gentle motion layer isolated with RepaintBoundary
          Positioned.fill(
            child: IgnorePointer(
              child: RepaintBoundary(
                child: disableAnimations
                    ? _buildStaticAtmosphere()
                    : AnimatedBuilder(
                        animation: _animation,
                        builder: (context, _) {
                          final val = _animation.value;
                          final shiftX1 = 26.0 * math.sin(val * math.pi);
                          final shiftY1 = 20.0 * (1.0 - math.cos(val * math.pi));
                          final shiftX2 = -22.0 * math.cos(val * math.pi);
                          final shiftY2 = -18.0 * math.sin(val * math.pi);

                          return Stack(
                            children: [
                              // Soft atmospheric white/blue lighting at top right (subtle drift)
                              Positioned(
                                right: -100 + shiftX1,
                                top: -100 + shiftY1,
                                child: Container(
                                  width: 520,
                                  height: 520,
                                  decoration: BoxDecoration(
                                    shape: BoxShape.circle,
                                    gradient: RadialGradient(
                                      colors: [
                                        Colors.white.withValues(alpha: 0.9),
                                        const Color(0xFFE2EBF5).withValues(alpha: 0.45),
                                        Colors.transparent,
                                      ],
                                    ),
                                  ),
                                ),
                              ),
                              // Subtle champagne gold ambient glow at bottom left (subtle drift)
                              Positioned(
                                left: -120 + shiftX2,
                                bottom: -120 + shiftY2,
                                child: Container(
                                  width: 480,
                                  height: 480,
                                  decoration: BoxDecoration(
                                    shape: BoxShape.circle,
                                    gradient: RadialGradient(
                                      colors: [
                                        ThreatLensColors.primaryGold.withValues(alpha: 0.055),
                                        ThreatLensColors.goldLight.withValues(alpha: 0.02),
                                        Colors.transparent,
                                      ],
                                    ),
                                  ),
                                ),
                              ),
                              // Faint luxury forensic geometric curves
                              const Positioned.fill(
                                child: CustomPaint(
                                  painter: _ForensicAtmospherePainter(),
                                ),
                              ),
                            ],
                          );
                        },
                      ),
              ),
            ),
          ),
          // Child content
          widget.child,
        ],
      ),
    );
  }

  Widget _buildStaticAtmosphere() {
    return Stack(
      children: [
        Positioned(
          right: -100,
          top: -100,
          child: Container(
            width: 520,
            height: 520,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: RadialGradient(
                colors: [
                  Colors.white.withValues(alpha: 0.9),
                  const Color(0xFFE2EBF5).withValues(alpha: 0.45),
                  Colors.transparent,
                ],
              ),
            ),
          ),
        ),
        Positioned(
          left: -120,
          bottom: -120,
          child: Container(
            width: 480,
            height: 480,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              gradient: RadialGradient(
                colors: [
                  ThreatLensColors.primaryGold.withValues(alpha: 0.055),
                  ThreatLensColors.goldLight.withValues(alpha: 0.02),
                  Colors.transparent,
                ],
              ),
            ),
          ),
        ),
        const Positioned.fill(
          child: CustomPaint(
            painter: _ForensicAtmospherePainter(),
          ),
        ),
      ],
    );
  }
}

class _ForensicAtmospherePainter extends CustomPainter {
  const _ForensicAtmospherePainter();

  @override
  void paint(Canvas canvas, Size size) {
    final strokePaint = Paint()
      ..color = const Color(0xFFC5A880).withValues(alpha: 0.04)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.0;

    final path1 = Path();
    path1.moveTo(0, size.height * 0.22);
    path1.quadraticBezierTo(
      size.width * 0.45,
      size.height * 0.16,
      size.width,
      size.height * 0.35,
    );
    canvas.drawPath(path1, strokePaint);

    final path2 = Path();
    path2.moveTo(size.width * 0.1, 0);
    path2.quadraticBezierTo(
      size.width * 0.5,
      size.height * 0.45,
      size.width * 0.9,
      size.height,
    );
    canvas.drawPath(path2, strokePaint);
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}
