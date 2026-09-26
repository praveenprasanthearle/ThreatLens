import 'package:flutter/material.dart';
import '../theme/threat_lens_colors.dart';

class PulsingStatusDot extends StatefulWidget {
  final double size;
  final Color color;
  final double maxPulseRadius;
  final Duration period;

  const PulsingStatusDot({
    super.key,
    this.size = 6.0,
    this.color = ThreatLensColors.severitySafe,
    this.maxPulseRadius = 14.0,
    this.period = const Duration(milliseconds: 3200),
  });

  @override
  State<PulsingStatusDot> createState() => _PulsingStatusDotState();
}

class _PulsingStatusDotState extends State<PulsingStatusDot>
    with SingleTickerProviderStateMixin {
  late AnimationController _controller;
  late Animation<double> _animation;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: widget.period,
    )..repeat();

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

    if (disableAnimations) {
      return Container(
        width: widget.size,
        height: widget.size,
        decoration: BoxDecoration(
          color: widget.color,
          shape: BoxShape.circle,
        ),
      );
    }

    return RepaintBoundary(
      child: SizedBox(
        width: widget.maxPulseRadius,
        height: widget.maxPulseRadius,
        child: Center(
          child: AnimatedBuilder(
            animation: _animation,
            builder: (context, child) {
              final val = _animation.value;
              // Subtle breathing: outer ring scales up as opacity fades gently out
              final ringScale = widget.size + (widget.maxPulseRadius - widget.size) * val;
              final ringOpacity = (1.0 - val) * 0.38;

              return Stack(
                alignment: Alignment.center,
                children: [
                  // Subtle breathing aura
                  Container(
                    width: ringScale,
                    height: ringScale,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: widget.color.withValues(alpha: ringOpacity.clamp(0.0, 1.0)),
                    ),
                  ),
                  // Solid crisp center core dot
                  Container(
                    width: widget.size,
                    height: widget.size,
                    decoration: BoxDecoration(
                      color: widget.color,
                      shape: BoxShape.circle,
                    ),
                  ),
                ],
              );
            },
          ),
        ),
      ),
    );
  }
}
