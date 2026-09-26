import 'dart:convert';
import 'dart:typed_data';
import 'package:http/http.dart' as http;
import '../config/api_config.dart';
import '../models/evidence_detail_model.dart';
import 'api_client.dart';
import 'storage_service.dart';

class EvidenceService {
  final ApiClient _apiClient;
  final StorageService _storageService;

  EvidenceService({ApiClient? apiClient, StorageService? storageService})
      : _apiClient = apiClient ?? ApiClient(),
        _storageService = storageService ?? StorageService();

  Future<EvidenceDetailModel> uploadEmlBytes({
    required String investigationId,
    required String filename,
    required Uint8List fileBytes,
  }) async {
    final token = await _storageService.getAccessToken();
    final uri = Uri.parse('${ApiConfig.investigationsUrl}/$investigationId/evidence/upload');
    final request = http.MultipartRequest('POST', uri);

    if (token != null && token.isNotEmpty) {
      request.headers['Authorization'] = 'Bearer $token';
    }

    request.files.add(
      http.MultipartFile.fromBytes(
        'file',
        fileBytes,
        filename: filename,
      ),
    );

    final streamedResponse = await request.send();
    final response = await http.Response.fromStream(streamedResponse);

    if (response.statusCode >= 200 && response.statusCode < 300) {
      final json = jsonDecode(utf8.decode(response.bodyBytes));
      return EvidenceDetailModel.fromJson(json);
    }
    throw ApiException(
      message: 'Failed to upload .eml file (Status: ${response.statusCode})',
      statusCode: response.statusCode,
    );
  }

  Future<EvidenceDetailModel> submitRawEmail({
    required String investigationId,
    required String rawContent,
    String filename = 'pasted_email.eml',
  }) async {
    final response = await _apiClient.post(
      '${ApiConfig.investigationsUrl}/$investigationId/evidence/raw-email',
      body: {
        'raw_content': rawContent,
        'filename': filename,
      },
    );
    return EvidenceDetailModel.fromJson(response);
  }

  Future<EvidenceDetailModel> submitHeaders({
    required String investigationId,
    required String headersText,
  }) async {
    final response = await _apiClient.post(
      '${ApiConfig.investigationsUrl}/$investigationId/evidence/headers',
      body: {
        'headers_text': headersText,
      },
    );
    return EvidenceDetailModel.fromJson(response);
  }

  Future<EvidenceDetailModel> submitUrl({
    required String investigationId,
    required String url,
  }) async {
    final response = await _apiClient.post(
      '${ApiConfig.investigationsUrl}/$investigationId/evidence/url',
      body: {
        'url': url,
      },
    );
    return EvidenceDetailModel.fromJson(response);
  }

  Future<List<EvidenceDetailModel>> listEvidence(String investigationId) async {
    final response = await _apiClient.get('${ApiConfig.investigationsUrl}/$investigationId/evidence');
    if (response is Map<String, dynamic> && response.containsKey('items')) {
      final List<dynamic> items = response['items'];
      return items.map((i) => EvidenceDetailModel.fromJson(i)).toList();
    }
    return [];
  }

  Future<EvidenceDetailModel> getEvidenceDetail(String investigationId, String evidenceId) async {
    final response = await _apiClient.get('${ApiConfig.investigationsUrl}/$investigationId/evidence/$evidenceId');
    return EvidenceDetailModel.fromJson(response);
  }
}
