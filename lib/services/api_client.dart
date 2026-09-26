import 'dart:convert';
import 'dart:io';
import 'package:http/http.dart' as http;
import 'storage_service.dart';

import '../config/api_config.dart';

class ApiException implements Exception {
  final String message;
  final int statusCode;

  ApiException({required this.message, required this.statusCode});

  @override
  String toString() => message;
}

class ApiClient {
  final StorageService _storageService;
  final http.Client _httpClient;

  ApiClient({StorageService? storageService, http.Client? httpClient})
      : _storageService = storageService ?? StorageService(),
        _httpClient = httpClient ?? http.Client();

  Future<Map<String, String>> _getHeaders({bool includeAuth = true}) async {
    final headers = <String, String>{
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    };

    if (includeAuth) {
      final token = await _storageService.getAccessToken();
      if (token != null && token.isNotEmpty) {
        headers['Authorization'] = 'Bearer $token';
      }
    }
    return headers;
  }

  String _extractErrorMessage(http.Response response) {
    try {
      final data = jsonDecode(utf8.decode(response.bodyBytes));
      if (data is Map<String, dynamic> && data.containsKey('detail')) {
        return data['detail'].toString();
      }
    } catch (_) {}
    return 'Forensics API request failed (Status: ${response.statusCode})';
  }

  Future<bool> _tryRefreshToken() async {
    final refreshToken = await _storageService.getRefreshToken();
    if (refreshToken == null || refreshToken.isEmpty) return false;
    try {
      final res = await _httpClient.post(
        Uri.parse(ApiConfig.refreshUrl),
        headers: {'Content-Type': 'application/json', 'Accept': 'application/json'},
        body: jsonEncode({'refresh_token': refreshToken}),
      );
      if (res.statusCode >= 200 && res.statusCode < 300) {
        final data = jsonDecode(utf8.decode(res.bodyBytes));
        if (data is Map<String, dynamic> && data.containsKey('access_token')) {
          await _storageService.saveTokens(
            accessToken: data['access_token'].toString(),
            refreshToken: (data['refresh_token'] ?? refreshToken).toString(),
          );
          return true;
        }
      }
    } catch (_) {}
    await _storageService.clearAll();
    return false;
  }

  Future<dynamic> get(String url, {bool includeAuth = true, bool isRetry = false}) async {
    try {
      final headers = await _getHeaders(includeAuth: includeAuth);
      final response = await _httpClient.get(Uri.parse(url), headers: headers);
      if (response.statusCode >= 200 && response.statusCode < 300) {
        return jsonDecode(utf8.decode(response.bodyBytes));
      }

      if (response.statusCode == 401 && includeAuth && !isRetry) {
        final refreshed = await _tryRefreshToken();
        if (refreshed) {
          return await get(url, includeAuth: true, isRetry: true);
        }
        throw ApiException(
          message: 'Analyst session expired. Please sign in again.',
          statusCode: 401,
        );
      }

      throw ApiException(
        message: _extractErrorMessage(response),
        statusCode: response.statusCode,
      );
    } on SocketException {
      throw ApiException(
        message: 'Cannot reach ThreatLens forensic backend. Check server connectivity.',
        statusCode: 0,
      );
    }
  }

  Future<dynamic> post(String url, {Map<String, dynamic>? body, bool includeAuth = true, bool isRetry = false}) async {
    try {
      final headers = await _getHeaders(includeAuth: includeAuth);
      final response = await _httpClient.post(
        Uri.parse(url),
        headers: headers,
        body: body != null ? jsonEncode(body) : null,
      );
      if (response.statusCode >= 200 && response.statusCode < 300) {
        return jsonDecode(utf8.decode(response.bodyBytes));
      }

      if (response.statusCode == 401 && includeAuth && !isRetry) {
        final refreshed = await _tryRefreshToken();
        if (refreshed) {
          return await post(url, body: body, includeAuth: true, isRetry: true);
        }
        throw ApiException(
          message: 'Analyst session expired. Please sign in again.',
          statusCode: 401,
        );
      }

      throw ApiException(
        message: _extractErrorMessage(response),
        statusCode: response.statusCode,
      );
    } on SocketException {
      throw ApiException(
        message: 'Cannot reach ThreatLens forensic backend. Check server connectivity.',
        statusCode: 0,
      );
    }
  }

  Future<dynamic> delete(String url, {bool includeAuth = true, bool isRetry = false}) async {
    try {
      final headers = await _getHeaders(includeAuth: includeAuth);
      final response = await _httpClient.delete(Uri.parse(url), headers: headers);
      if (response.statusCode >= 200 && response.statusCode < 300) {
        return jsonDecode(utf8.decode(response.bodyBytes));
      }

      if (response.statusCode == 401 && includeAuth && !isRetry) {
        final refreshed = await _tryRefreshToken();
        if (refreshed) {
          return await delete(url, includeAuth: true, isRetry: true);
        }
        throw ApiException(
          message: 'Analyst session expired. Please sign in again.',
          statusCode: 401,
        );
      }

      throw ApiException(
        message: _extractErrorMessage(response),
        statusCode: response.statusCode,
      );
    } on SocketException {
      throw ApiException(
        message: 'Cannot reach ThreatLens forensic backend. Check server connectivity.',
        statusCode: 0,
      );
    }
  }

  Future<dynamic> uploadFile(
    String url, {
    required List<int> fileBytes,
    required String filename,
    String fileField = 'file',
    bool includeAuth = true,
  }) async {
    try {
      final uri = Uri.parse(url);
      final request = http.MultipartRequest('POST', uri);

      if (includeAuth) {
        final token = await _storageService.getAccessToken();
        if (token != null && token.isNotEmpty) {
          request.headers['Authorization'] = 'Bearer $token';
        }
      }

      request.files.add(
        http.MultipartFile.fromBytes(
          fileField,
          fileBytes,
          filename: filename,
        ),
      );

      final streamedResponse = await request.send();
      final response = await http.Response.fromStream(streamedResponse);

      if (response.statusCode >= 200 && response.statusCode < 300) {
        return jsonDecode(utf8.decode(response.bodyBytes));
      }
      throw ApiException(
        message: _extractErrorMessage(response),
        statusCode: response.statusCode,
      );
    } on SocketException {
      throw ApiException(
        message: 'Cannot reach ThreatLens forensic backend. Check server connectivity.',
        statusCode: 0,
      );
    }
  }
}
