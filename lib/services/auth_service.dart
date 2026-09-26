import '../config/api_config.dart';
import '../models/auth_token_model.dart';
import '../models/user_model.dart';
import 'api_client.dart';
import 'storage_service.dart';

class AuthService {
  final ApiClient _apiClient;
  final StorageService _storageService;

  AuthService({ApiClient? apiClient, StorageService? storageService})
      : _apiClient = apiClient ?? ApiClient(),
        _storageService = storageService ?? StorageService();

  Future<AuthTokenModel> register({
    required String email,
    required String password,
    required String fullName,
    String role = 'analyst',
  }) async {
    final response = await _apiClient.post(
      ApiConfig.registerUrl,
      body: {
        'email': email.trim(),
        'password': password,
        'full_name': fullName.trim(),
        'role': role,
      },
      includeAuth: false,
    );

    final authData = AuthTokenModel.fromJson(response);
    await _storageService.saveTokens(
      accessToken: authData.accessToken,
      refreshToken: authData.refreshToken,
    );
    await _storageService.saveUser(authData.user);
    return authData;
  }

  Future<AuthTokenModel> login({
    required String email,
    required String password,
  }) async {
    final response = await _apiClient.post(
      ApiConfig.loginUrl,
      body: {
        'email': email.trim(),
        'password': password,
      },
      includeAuth: false,
    );

    final authData = AuthTokenModel.fromJson(response);
    await _storageService.saveTokens(
      accessToken: authData.accessToken,
      refreshToken: authData.refreshToken,
    );
    await _storageService.saveUser(authData.user);
    return authData;
  }

  Future<Map<String, dynamic>> requestOtp({
    required String email,
    String purpose = 'login_2fa',
  }) async {
    final response = await _apiClient.post(
      ApiConfig.otpRequestUrl,
      body: {
        'email': email.trim(),
        'purpose': purpose,
      },
      includeAuth: false,
    );
    return response as Map<String, dynamic>;
  }

  Future<AuthTokenModel> verifyOtp({
    required String email,
    required String otpCode,
    String purpose = 'login_2fa',
  }) async {
    final response = await _apiClient.post(
      ApiConfig.otpVerifyUrl,
      body: {
        'email': email.trim(),
        'otp_code': otpCode.trim(),
        'purpose': purpose,
      },
      includeAuth: false,
    );

    final authData = AuthTokenModel.fromJson(response);
    await _storageService.saveTokens(
      accessToken: authData.accessToken,
      refreshToken: authData.refreshToken,
    );
    await _storageService.saveUser(authData.user);
    return authData;
  }

  Future<UserModel?> getProfile() async {
    try {
      final response = await _apiClient.get(ApiConfig.meUrl);
      final user = UserModel.fromJson(response);
      await _storageService.saveUser(user);
      return user;
    } catch (_) {
      return null;
    }
  }

  Future<void> logout() async {
    try {
      await _apiClient.post(ApiConfig.logoutUrl);
    } catch (_) {}
    await _storageService.clearAll();
  }

  Future<bool> isAuthenticated() async {
    final token = await _storageService.getAccessToken();
    return token != null && token.isNotEmpty;
  }

  Future<UserModel?> getCachedUser() async {
    return await _storageService.getUser();
  }
}
