import 'dart:async';
import 'package:flutter/foundation.dart' show kReleaseMode;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:provider/provider.dart';
import '../providers/auth_provider.dart';
import '../theme/threat_lens_colors.dart';
import '../theme/threat_lens_typography.dart';
import '../utils/validators.dart';
import '../widgets/glass_card.dart';
import '../widgets/premium_button.dart';

enum AuthMode { login, otp, register }

class AuthScreen extends StatefulWidget {
  const AuthScreen({super.key});

  @override
  State<AuthScreen> createState() => _AuthScreenState();
}

class _AuthScreenState extends State<AuthScreen> {
  final _formKey = GlobalKey<FormState>();
  AuthMode _authMode = AuthMode.login;
  bool _obscurePassword = true;

  final _emailController = TextEditingController();
  final _passwordController = TextEditingController();
  final _fullNameController = TextEditingController();
  final _otpController = TextEditingController();
  String _selectedRole = 'analyst';

  // OTP State
  int _otpStep = 1; // 1 = Enter Email, 2 = Enter OTP
  Timer? _cooldownTimer;
  int _resendCooldownSeconds = 0;
  Timer? _expiryTimer;
  int _otpExpiresInSeconds = 0;

  @override
  void dispose() {
    _emailController.dispose();
    _passwordController.dispose();
    _fullNameController.dispose();
    _otpController.dispose();
    _cooldownTimer?.cancel();
    _expiryTimer?.cancel();
    super.dispose();
  }

  void _startTimers(int expirySeconds, int cooldownSeconds) {
    _cooldownTimer?.cancel();
    _expiryTimer?.cancel();

    setState(() {
      _resendCooldownSeconds = cooldownSeconds;
      _otpExpiresInSeconds = expirySeconds;
    });

    _cooldownTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (_resendCooldownSeconds > 0) {
        setState(() => _resendCooldownSeconds--);
      } else {
        timer.cancel();
      }
    });

    _expiryTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (_otpExpiresInSeconds > 0) {
        setState(() => _otpExpiresInSeconds--);
      } else {
        timer.cancel();
      }
    });
  }

  void _submit() async {
    if (!_formKey.currentState!.validate()) return;
    final authProvider = context.read<AuthProvider>();

    if (_authMode == AuthMode.register) {
      await authProvider.register(
        email: _emailController.text.trim(),
        password: _passwordController.text,
        fullName: _fullNameController.text.trim(),
        role: _selectedRole,
      );
    } else if (_authMode == AuthMode.login) {
      await authProvider.login(
        _emailController.text.trim(),
        _passwordController.text,
      );
    } else if (_authMode == AuthMode.otp) {
      if (_otpStep == 1) {
        await _requestOtp();
      } else {
        await _verifyOtp();
      }
    }
  }

  Future<void> _requestOtp() async {
    final email = _emailController.text.trim();
    final authProvider = context.read<AuthProvider>();
    final success = await authProvider.requestOtp(email);
    if (success && mounted) {
      final report = authProvider.otpDeliveryReport;
      final expiry = (report?['expires_in'] as num?)?.toInt() ??
          (report?['expires_in_seconds'] as num?)?.toInt() ??
          300;
      final cooldown = (report?['resend_cooldown'] as num?)?.toInt() ??
          (report?['cooldown_seconds'] as num?)?.toInt() ??
          60;
      _startTimers(expiry, cooldown);

      setState(() {
        _otpStep = 2;
        _otpController.clear();
      });
    }
  }

  Future<void> _verifyOtp() async {
    final email = _emailController.text.trim();
    final otpCode = _otpController.text.trim();
    final authProvider = context.read<AuthProvider>();
    await authProvider.verifyOtp(email, otpCode);
  }

  void _fillDemoCredentials() {
    setState(() {
      _authMode = AuthMode.login;
      _emailController.text = 'analyst.praveen@threatlens.sec';
      _passwordController.text = 'SecurePassword123!';
    });
  }

  String _formatTime(int totalSeconds) {
    final m = totalSeconds ~/ 60;
    final s = totalSeconds % 60;
    return '${m.toString().padLeft(2, '0')}:${s.toString().padLeft(2, '0')}';
  }

  @override
  Widget build(BuildContext context) {
    final authProvider = context.watch<AuthProvider>();
    final isLoading = authProvider.status == AuthStatus.authenticating;

    return Scaffold(
      backgroundColor: ThreatLensColors.background,
      body: Stack(
        children: [
          // Background Gradient
          Positioned.fill(
            child: Container(
              decoration: const BoxDecoration(
                gradient: LinearGradient(
                  begin: Alignment.topLeft,
                  end: Alignment.bottomRight,
                  colors: [
                    Color(0xFFF8FAFC),
                    Color(0xFFF1F5F9),
                    Color(0xFFF4F6F8),
                  ],
                ),
              ),
            ),
          ),
          // Glow Accents
          Positioned(
            top: -100,
            right: -100,
            child: Container(
              width: 380,
              height: 380,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                gradient: RadialGradient(
                  colors: [
                    ThreatLensColors.primaryGold.withValues(alpha: 0.08),
                    Colors.transparent,
                  ],
                ),
              ),
            ),
          ),
          Positioned(
            bottom: -80,
            left: -80,
            child: Container(
              width: 320,
              height: 320,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                gradient: RadialGradient(
                  colors: [
                    ThreatLensColors.cyberCyan.withValues(alpha: 0.05),
                    Colors.transparent,
                  ],
                ),
              ),
            ),
          ),

          // Central Login Card
          Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 30),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 480),
                child: Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    // Shield Emblem
                    Container(
                      width: 64,
                      height: 64,
                      decoration: BoxDecoration(
                        color: Colors.white,
                        borderRadius: BorderRadius.circular(18),
                        border: Border.all(
                          color: ThreatLensColors.primaryGold.withValues(alpha: 0.6),
                          width: 1.5,
                        ),
                        boxShadow: [
                          BoxShadow(
                            color: ThreatLensColors.primaryGold.withValues(alpha: 0.2),
                            blurRadius: 20,
                            offset: const Offset(0, 4),
                          ),
                          BoxShadow(
                            color: Colors.black.withValues(alpha: 0.03),
                            blurRadius: 10,
                            offset: const Offset(0, 2),
                          ),
                        ],
                      ),
                      child: const Center(
                        child: Icon(
                          Icons.shield_rounded,
                          color: ThreatLensColors.primaryGold,
                          size: 32,
                        ),
                      ),
                    ),
                    const SizedBox(height: 18),

                    // Branding Title & Subtitle
                    Text(
                      'THREATLENS',
                      style: ThreatLensTypography.displayMedium.copyWith(
                        letterSpacing: 1.2,
                        fontWeight: FontWeight.w800,
                        color: ThreatLensColors.deepNavy,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      'SOC FORENSIC SUITE',
                      style: ThreatLensTypography.bodySmall.copyWith(
                        color: ThreatLensColors.primaryGold,
                        fontWeight: FontWeight.w700,
                        letterSpacing: 1.0,
                        fontSize: 11,
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'AI-POWERED EMAIL THREAT DETECTION & FORENSICS',
                      style: ThreatLensTypography.bodySmall.copyWith(
                        color: ThreatLensColors.textMuted,
                        letterSpacing: 0.5,
                        fontSize: 10.5,
                      ),
                      textAlign: TextAlign.center,
                    ),
                    const SizedBox(height: 24),

                    // Form Glass Card
                    GlassCard(
                      padding: const EdgeInsets.all(26),
                      child: Form(
                        key: _formKey,
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            // 3-Way Mode Switcher Tabs
                            Container(
                              padding: const EdgeInsets.all(4),
                              decoration: BoxDecoration(
                                color: ThreatLensColors.surfaceElevated,
                                borderRadius: BorderRadius.circular(10),
                                border: Border.all(color: ThreatLensColors.border),
                              ),
                              child: Row(
                                children: [
                                  _buildTabItem(
                                    label: 'Analyst Sign In',
                                    mode: AuthMode.login,
                                    icon: Icons.lock_outline_rounded,
                                    authProvider: authProvider,
                                  ),
                                  _buildTabItem(
                                    label: 'OTP / 2FA',
                                    mode: AuthMode.otp,
                                    icon: Icons.pin_outlined,
                                    authProvider: authProvider,
                                  ),
                                  _buildTabItem(
                                    label: 'Register Analyst',
                                    mode: AuthMode.register,
                                    icon: Icons.person_add_outlined,
                                    authProvider: authProvider,
                                  ),
                                ],
                              ),
                            ),
                            const SizedBox(height: 20),

                            // Error Banner
                            if (authProvider.errorMessage != null) ...[
                              Container(
                                padding: const EdgeInsets.all(12),
                                decoration: BoxDecoration(
                                  color: ThreatLensColors.severityCriticalBg,
                                  borderRadius: BorderRadius.circular(10),
                                  border: Border.all(color: ThreatLensColors.severityCriticalBorder),
                                ),
                                child: Row(
                                  children: [
                                    const Icon(
                                      Icons.error_outline_rounded,
                                      color: ThreatLensColors.severityCritical,
                                      size: 18,
                                    ),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        authProvider.errorMessage!,
                                        style: ThreatLensTypography.bodySmall.copyWith(
                                          color: ThreatLensColors.severityCritical,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(height: 16),
                            ],

                            // Conditional Fields Based on Mode
                            if (_authMode == AuthMode.register) ...[
                              // Full Name
                              TextFormField(
                                controller: _fullNameController,
                                decoration: const InputDecoration(
                                  labelText: 'Full Name',
                                  hintText: 'e.g. Praveen, Lead Analyst',
                                  prefixIcon: Icon(Icons.badge_outlined, size: 20),
                                ),
                                validator: (val) {
                                  if (val == null || val.trim().length < 2) {
                                    return 'Please enter your full name (minimum 2 characters)';
                                  }
                                  return null;
                                },
                              ),
                              const SizedBox(height: 14),

                              // Security Role
                              DropdownButtonFormField<String>(
                                initialValue: _selectedRole,
                                decoration: const InputDecoration(
                                  labelText: 'Security Role',
                                  prefixIcon: Icon(Icons.shield_outlined, size: 20),
                                ),
                                dropdownColor: ThreatLensColors.surfaceCard,
                                style: ThreatLensTypography.bodyLarge,
                                items: const [
                                  DropdownMenuItem(
                                    value: 'analyst',
                                    child: Text('Forensic Analyst'),
                                  ),
                                  DropdownMenuItem(
                                    value: 'investigator',
                                    child: Text('Lead Investigator'),
                                  ),
                                  DropdownMenuItem(
                                    value: 'admin',
                                    child: Text('SOC Administrator'),
                                  ),
                                ],
                                onChanged: (val) {
                                  if (val != null) {
                                    setState(() => _selectedRole = val);
                                  }
                                },
                              ),
                              const SizedBox(height: 14),

                              // Email
                              _buildEmailField(),
                              const SizedBox(height: 14),

                              // Password
                              _buildPasswordField(),
                              const SizedBox(height: 22),

                              // Register Button
                              PremiumButton(
                                label: 'CREATE ANALYST ACCOUNT',
                                isLoading: isLoading,
                                onPressed: _submit,
                                icon: Icons.person_add_rounded,
                              ),
                            ] else if (_authMode == AuthMode.login) ...[
                              // Email
                              _buildEmailField(),
                              const SizedBox(height: 14),

                              // Password
                              _buildPasswordField(),
                              const SizedBox(height: 22),

                              // Sign In Button
                              PremiumButton(
                                label: 'SECURE SIGN IN',
                                isLoading: isLoading,
                                onPressed: _submit,
                                icon: Icons.login_rounded,
                              ),
                              const SizedBox(height: 14),

                              // Demo Quick Fill
                              Center(
                                child: TextButton.icon(
                                  onPressed: _fillDemoCredentials,
                                  icon: const Icon(Icons.vpn_key_outlined, size: 15, color: ThreatLensColors.primaryGold),
                                  label: Text(
                                    'Use Analyst Demo Credentials (Praveen)',
                                    style: ThreatLensTypography.bodySmall.copyWith(
                                      color: ThreatLensColors.primaryGold,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                ),
                              ),
                            ] else ...[
                              // OTP Flow (Step 1 or Step 2)
                              _buildOtpFlow(authProvider, isLoading),
                            ],
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: 20),
                    Text(
                      'End-to-End Cryptographic Session Integrity • JWT & HMAC-SHA256 Verified',
                      style: ThreatLensTypography.monoSmall.copyWith(
                        fontSize: 10,
                        color: ThreatLensColors.textMuted,
                      ),
                      textAlign: TextAlign.center,
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildTabItem({
    required String label,
    required AuthMode mode,
    required IconData icon,
    required AuthProvider authProvider,
  }) {
    final isSelected = _authMode == mode;
    return Expanded(
      child: InkWell(
        onTap: () {
          setState(() {
            _authMode = mode;
            _otpStep = 1;
            authProvider.clearError();
          });
        },
        borderRadius: BorderRadius.circular(8),
        child: Container(
          padding: const EdgeInsets.symmetric(vertical: 8),
          decoration: BoxDecoration(
            color: isSelected ? Colors.white : Colors.transparent,
            borderRadius: BorderRadius.circular(8),
            boxShadow: isSelected
                ? [
                    BoxShadow(
                      color: Colors.black.withValues(alpha: 0.04),
                      blurRadius: 4,
                      offset: const Offset(0, 1),
                    ),
                  ]
                : null,
          ),
          alignment: Alignment.center,
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(
                icon,
                size: 14,
                color: isSelected ? ThreatLensColors.primaryGold : ThreatLensColors.textMuted,
              ),
              const SizedBox(width: 4),
              Flexible(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: ThreatLensTypography.titleMedium.copyWith(
                    fontSize: 11.5,
                    fontWeight: isSelected ? FontWeight.w700 : FontWeight.w500,
                    color: isSelected ? ThreatLensColors.deepNavy : ThreatLensColors.textMuted,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildEmailField() {
    return TextFormField(
      controller: _emailController,
      keyboardType: TextInputType.emailAddress,
      decoration: const InputDecoration(
        labelText: 'Official Email',
        hintText: 'analyst@threatlens.sec',
        prefixIcon: Icon(Icons.alternate_email_rounded, size: 20),
      ),
      validator: Validators.validateEmail,
    );
  }

  Widget _buildPasswordField() {
    return TextFormField(
      controller: _passwordController,
      obscureText: _obscurePassword,
      decoration: InputDecoration(
        labelText: 'Password',
        hintText: '••••••••',
        prefixIcon: const Icon(Icons.lock_outline_rounded, size: 20),
        suffixIcon: IconButton(
          icon: Icon(
            _obscurePassword ? Icons.visibility_off_outlined : Icons.visibility_outlined,
            size: 20,
            color: ThreatLensColors.textMuted,
          ),
          onPressed: () {
            setState(() => _obscurePassword = !_obscurePassword);
          },
        ),
      ),
      validator: Validators.validatePassword,
    );
  }

  Widget _buildOtpFlow(AuthProvider authProvider, bool isLoading) {
    if (_otpStep == 1) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: ThreatLensColors.primaryGold.withValues(alpha: 0.08),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: ThreatLensColors.primaryGold.withValues(alpha: 0.25)),
            ),
            child: Row(
              children: [
                const Icon(Icons.info_outline_rounded, size: 18, color: ThreatLensColors.primaryGold),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Passwordless MFA: Enter your registered analyst email to receive a secure 6-digit one-time passcode.',
                    style: ThreatLensTypography.bodySmall.copyWith(
                      color: ThreatLensColors.deepNavy,
                      fontSize: 11.5,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 16),
          _buildEmailField(),
          const SizedBox(height: 22),
          PremiumButton(
            label: 'DISPATCH 6-DIGIT PASSCODE',
            isLoading: isLoading,
            onPressed: _submit,
            icon: Icons.send_rounded,
          ),
        ],
      );
    }

    // Step 2: Enter OTP
    final report = authProvider.otpDeliveryReport;
    final isSimulated = !kReleaseMode && (
        report?['delivery_provider'] == 'dev_console' ||
        report?['delivery_status'] == 'simulated' ||
        report?['dev_code'] != null ||
        report?['debug_otp'] != null);
    final debugOtp = isSimulated ? ((report?['dev_code'] ?? report?['debug_otp']) as String?) : null;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        // Target Email Banner with "Change" option
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
          decoration: BoxDecoration(
            color: ThreatLensColors.surfaceElevated,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: ThreatLensColors.border),
          ),
          child: Row(
            children: [
              const Icon(Icons.mail_outline_rounded, size: 18, color: ThreatLensColors.primaryGold),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Passcode dispatched to:',
                      style: ThreatLensTypography.bodySmall.copyWith(
                        fontSize: 10,
                        color: ThreatLensColors.textMuted,
                      ),
                    ),
                    Text(
                      _emailController.text.trim(),
                      style: ThreatLensTypography.monoSmall.copyWith(
                        fontWeight: FontWeight.w700,
                        color: ThreatLensColors.deepNavy,
                        fontSize: 12,
                      ),
                    ),
                  ],
                ),
              ),
              TextButton(
                onPressed: () {
                  setState(() {
                    _otpStep = 1;
                    _otpController.clear();
                  });
                },
                style: TextButton.styleFrom(
                  padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                  minimumSize: Size.zero,
                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                ),
                child: Text(
                  'Change',
                  style: ThreatLensTypography.bodySmall.copyWith(
                    color: ThreatLensColors.primaryGold,
                    fontWeight: FontWeight.w700,
                    fontSize: 11,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),

        // Delivery Status / Dev Mode Banner
        if (isSimulated) ...[
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: const Color(0xFFFEF3C7), // Light amber
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: const Color(0xFFF59E0B)),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    const Icon(Icons.code_rounded, size: 16, color: Color(0xFFB45309)),
                    const SizedBox(width: 6),
                    Text(
                      'DEVELOPMENT ENVIRONMENT SIMULATION',
                      style: ThreatLensTypography.monoSmall.copyWith(
                        fontSize: 10.5,
                        fontWeight: FontWeight.w800,
                        color: const Color(0xFFB45309),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  'SMTP not configured on backend. Passcode logged to console and provided below for instant verification:',
                  style: ThreatLensTypography.bodySmall.copyWith(
                    fontSize: 11,
                    color: const Color(0xFF78350F),
                  ),
                ),
                if (debugOtp != null) ...[
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
                        decoration: BoxDecoration(
                          color: Colors.white,
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: const Color(0xFFF59E0B)),
                        ),
                        child: Text(
                          debugOtp,
                          style: ThreatLensTypography.monoMedium.copyWith(
                            fontSize: 16,
                            fontWeight: FontWeight.w800,
                            letterSpacing: 3,
                            color: ThreatLensColors.deepNavy,
                          ),
                        ),
                      ),
                      const SizedBox(width: 10),
                      InkWell(
                        onTap: () {
                          setState(() {
                            _otpController.text = debugOtp;
                          });
                        },
                        child: Container(
                          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                          decoration: BoxDecoration(
                            color: const Color(0xFFD97706),
                            borderRadius: BorderRadius.circular(6),
                          ),
                          child: Text(
                            'Auto-Fill Code',
                            style: ThreatLensTypography.bodySmall.copyWith(
                              color: Colors.white,
                              fontWeight: FontWeight.w700,
                              fontSize: 11,
                            ),
                          ),
                        ),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 14),
        ] else ...[
          Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: ThreatLensColors.severityLowBg,
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: ThreatLensColors.severityLowBorder),
            ),
            child: Row(
              children: [
                const Icon(Icons.check_circle_outline_rounded, size: 18, color: ThreatLensColors.severityLow),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    'Live passcode dispatched via SMTP. Please check your inbox and corporate spam filter.',
                    style: ThreatLensTypography.bodySmall.copyWith(
                      color: ThreatLensColors.severityLow,
                      fontSize: 11.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
        ],

        // 6-Digit OTP Input Field
        TextFormField(
          controller: _otpController,
          keyboardType: TextInputType.number,
          inputFormatters: [
            FilteringTextInputFormatter.digitsOnly,
            LengthLimitingTextInputFormatter(6),
          ],
          textAlign: TextAlign.center,
          style: ThreatLensTypography.monoLarge.copyWith(
            letterSpacing: 8,
            fontSize: 22,
            fontWeight: FontWeight.w800,
            color: ThreatLensColors.deepNavy,
          ),
          decoration: const InputDecoration(
            labelText: '6-Digit One-Time Passcode',
            hintText: '000000',
            prefixIcon: Icon(Icons.pin_outlined, size: 20),
          ),
          validator: Validators.validateOtp,
        ),
        const SizedBox(height: 10),

        // Timer & Resend Controls
        Row(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Row(
              children: [
                const Icon(Icons.timer_outlined, size: 14, color: ThreatLensColors.textMuted),
                const SizedBox(width: 4),
                Text(
                  _otpExpiresInSeconds > 0
                      ? 'Expires in: ${_formatTime(_otpExpiresInSeconds)}'
                      : 'Passcode expired',
                  style: ThreatLensTypography.monoSmall.copyWith(
                    fontSize: 11,
                    color: _otpExpiresInSeconds > 0
                        ? ThreatLensColors.textMuted
                        : ThreatLensColors.severityCritical,
                    fontWeight: _otpExpiresInSeconds > 0 ? FontWeight.normal : FontWeight.w700,
                  ),
                ),
              ],
            ),
            TextButton.icon(
              onPressed: _resendCooldownSeconds == 0 && !isLoading
                  ? () => _requestOtp()
                  : null,
              icon: const Icon(Icons.refresh_rounded, size: 13),
              label: Text(
                _resendCooldownSeconds > 0
                    ? 'Resend in ${_resendCooldownSeconds}s'
                    : 'Resend Code',
                style: ThreatLensTypography.bodySmall.copyWith(
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 18),

        // Verify & Sign In Button
        PremiumButton(
          label: 'VERIFY & ENTER SOC',
          isLoading: isLoading,
          onPressed: _submit,
          icon: Icons.verified_user_rounded,
        ),
      ],
    );
  }
}
