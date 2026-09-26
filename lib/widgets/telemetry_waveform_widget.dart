import 'dart:math' as math;
import 'package:flutter/material.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';

class TelemetryWaveformWidget extends StatefulWidget {
  final double width;
  final double height;
  final String label;

  const TelemetryWaveformWidget({
    super.key,
    this.width = 240,
    this.height = 32,
    this.label = 'Monitoring incoming data...',
  });

  @override
  State<TelemetryWaveformWidget> createState() => _TelemetryWaveformWidgetState();
}

class _TelemetryWaveformWidgetState extends State<TelemetryWaveformWidget>
    with SingleTickerProviderStateMixin {
  late AnimationController _controller;

  @override
  void initState() {
    super.initState();
    _controller = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 5000),
    )..repeat();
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
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: Colors.white.withValues(alpha: 0.75),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(
          color: ThreatLensColors.primaryGold.withValues(alpha: 0.25),
          width: 1,
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          // Monitoring status label
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 5,
                height: 5,
                decoration: const BoxDecoration(
                  shape: BoxShape.circle,
                  color: ThreatLensColors.primaryGold,
                ),
              ),
              const SizedBox(width: 6),
              Text(
                widget.label,
                style: ThreatLensTypography.monoSmall.copyWith(
                  fontSize: 9.5,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 0.4,
                  color: ThreatLensColors.textSecondary,
                ),
              ),
            ],
          ),
          const SizedBox(width: 10),
          // Waveform line and moving signal particles
          RepaintBoundary(
            child: SizedBox(
              width: 90,
              height: 20,
              child: disableAnimations
                  ? const CustomPaint(
                      painter: _WaveformPainter(progress: 0.0),
                    )
                  : AnimatedBuilder(
                      animation: _controller,
                      builder: (context, _) {
                        return CustomPaint(
                          painter: _WaveformPainter(progress: _controller.value),
                        );
                      },
                    ),
            ),
          ),
        ],
      ),
    );
  }
}

class _WaveformPainter extends CustomPainter {
  final double progress;

  const _WaveformPainter({required this.progress});

  @override
  void paint(Canvas canvas, Size size) {
    final linePaint = Paint()
      ..color = ThreatLensColors.primaryGold.withValues(alpha: 0.28)
      ..strokeWidth = 1.2
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round;

    final path = Path();
    final midY = size.height / 2;
    final amplitude = size.height * 0.35;
    const wavelength = 2.0 * math.pi;

    // Draw baseline calm waveform
    for (double x = 0; x <= size.width; x += 1.0) {
      final normalizedX = x / size.width;
      final y = midY + math.sin(normalizedX * wavelength * 1.5) * amplitude;
      if (x == 0) {
        path.moveTo(x, y);
      } else {
        path.lineTo(x, y);
      }
    }
    canvas.drawPath(path, linePaint);

    // Draw 3 tiny signal dots moving slowly along the waveform
    final dotPaintGold = Paint()
      ..color = ThreatLensColors.primaryGold
      ..style = PaintingStyle.fill;

    final dotPaintCyan = Paint()
      ..color = ThreatLensColors.cyberCyan
      ..style = PaintingStyle.fill;

    final offsets = [0.0, 0.38, 0.72];

    for (int i = 0; i < offsets.length; i++) {
      final dotProgress = (progress + offsets[i]) % 1.0;
      final x = dotProgress * size.width;
      final normalizedX = x / size.width;
      final y = midY + math.sin(normalizedX * wavelength * 1.5) * amplitude;

      final paint = i == 1 ? dotPaintCyan : dotPaintGold;
      // Soft tiny center dot
      canvas.drawCircle(Offset(x, y), 2.0, paint);
    }
  }

  @override
  bool shouldRepaint(covariant _WaveformPainter oldDelegate) {
    return oldDelegate.progress != progress;
  }
}
