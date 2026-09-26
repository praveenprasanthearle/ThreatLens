class Validators {
  /// Strict RFC 5322 compliant regex ensuring proper username, '@', valid domain labels,
  /// and an alphabetic top-level domain (TLD) of at least 2 characters.
  static final RegExp _emailRegex = RegExp(
    r'^[a-zA-Z0-9.!#$%&’*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$',
  );

  /// Validates an email address.
  /// Rejects:
  /// - Empty or whitespace
  /// - Missing '@' or multiple '@'
  /// - Consecutive dots in local or domain part (e.g. `test..test@gmail.com`)
  /// - Missing domain or TLD (e.g. `abc@`, `abc@gmail`)
  /// - Leading '@' (e.g. `@gmail.com`)
  /// - Non-alphabetic or single-char TLDs
  /// Returns null if valid, or an error string if invalid.
  static String? validateEmail(String? value) {
    if (value == null || value.trim().isEmpty) {
      return 'Enter a valid email address.';
    }

    final trimmed = value.trim();

    // Reject consecutive dots
    if (trimmed.contains('..')) {
      return 'Enter a valid email address.';
    }

    // Must have exactly one '@'
    final atIndex = trimmed.indexOf('@');
    if (atIndex <= 0 || atIndex != trimmed.lastIndexOf('@')) {
      return 'Enter a valid email address.';
    }

    final localPart = trimmed.substring(0, atIndex);
    final domainPart = trimmed.substring(atIndex + 1);

    if (localPart.isEmpty || domainPart.isEmpty) {
      return 'Enter a valid email address.';
    }

    // Local part cannot begin or end with a dot (RFC 5322)
    if (localPart.startsWith('.') || localPart.endsWith('.')) {
      return 'Enter a valid email address.';
    }

    // Domain part must contain at least one dot and valid TLD
    final domainLabels = domainPart.split('.');
    if (domainLabels.length < 2) {
      return 'Enter a valid email address.';
    }

    for (final label in domainLabels) {
      if (label.isEmpty || label.startsWith('-') || label.endsWith('-')) {
        return 'Enter a valid email address.';
      }
    }

    final tld = domainLabels.last;
    if (tld.length < 2 || !RegExp(r'^[a-zA-Z]+$').hasMatch(tld)) {
      return 'Enter a valid email address.';
    }

    if (!_emailRegex.hasMatch(trimmed)) {
      return 'Enter a valid email address.';
    }

    return null;
  }

  /// Validates password strength (min 6 chars)
  static String? validatePassword(String? value) {
    if (value == null || value.length < 6) {
      return 'Password must be at least 6 characters.';
    }
    return null;
  }

  /// Validates 6-digit numeric OTP code
  static String? validateOtp(String? value) {
    if (value == null || value.trim().length != 6 || !RegExp(r'^\d{6}$').hasMatch(value.trim())) {
      return 'Enter the 6-digit verification code.';
    }
    return null;
  }
}
