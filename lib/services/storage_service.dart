import 'dart:convert';
import 'package:shared_preferences/shared_preferences.dart';
import '../models/user_model.dart';

class StorageService {
  static const String _keyAccessToken = 'tl_access_token';
  static const String _keyRefreshToken = 'tl_refresh_token';
  static const String _keyUser = 'tl_user_data';

  // Analyst Workspace Preferences
  static const String _keyWaveform = 'tl_pref_waveform';
  static const String _keyAutoRefresh = 'tl_pref_autorefresh';
  static const String _keySoundAlerts = 'tl_pref_sound_alerts';
  static const String _keyPassiveQuishing = 'tl_pref_passive_quishing';

  Future<void> saveTokens({required String accessToken, required String refreshToken}) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_keyAccessToken, accessToken);
    await prefs.setString(_keyRefreshToken, refreshToken);
  }

  Future<String?> getAccessToken() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_keyAccessToken);
  }

  Future<String?> getRefreshToken() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_keyRefreshToken);
  }

  Future<void> saveUser(UserModel user) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_keyUser, jsonEncode(user.toJson()));
  }

  Future<UserModel?> getUser() async {
    final prefs = await SharedPreferences.getInstance();
    final userStr = prefs.getString(_keyUser);
    if (userStr != null) {
      try {
        final Map<String, dynamic> data = jsonDecode(userStr);
        return UserModel.fromJson(data);
      } catch (_) {
        return null;
      }
    }
    return null;
  }

  // Preference accessors
  Future<bool> getWaveformEnabled() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_keyWaveform) ?? true;
  }

  Future<void> setWaveformEnabled(bool enabled) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_keyWaveform, enabled);
  }

  Future<int> getAutoRefreshInterval() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getInt(_keyAutoRefresh) ?? 30; // default 30s
  }

  Future<void> setAutoRefreshInterval(int seconds) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setInt(_keyAutoRefresh, seconds);
  }

  Future<bool> getSoundAlertsEnabled() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_keySoundAlerts) ?? false;
  }

  Future<void> setSoundAlertsEnabled(bool enabled) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_keySoundAlerts, enabled);
  }

  Future<bool> getPassiveQuishingEnabled() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getBool(_keyPassiveQuishing) ?? true;
  }

  Future<void> setPassiveQuishingEnabled(bool enabled) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool(_keyPassiveQuishing, enabled);
  }

  Future<void> clearAll() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove(_keyAccessToken);
    await prefs.remove(_keyRefreshToken);
    await prefs.remove(_keyUser);
  }
}
