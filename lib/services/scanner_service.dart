import '../config/api_config.dart';
import '../models/investigation_model.dart';
import '../models/scan_result_model.dart';
import 'api_client.dart';

class ScannerService {
  final ApiClient _apiClient;

  ScannerService({ApiClient? apiClient}) : _apiClient = apiClient ?? ApiClient();

  Future<QuickScanResultModel> quickScan({
    required String scanType,
    required String content,
    String? filename,
  }) async {
    final response = await _apiClient.post(
      ApiConfig.scannerQuickScanUrl,
      body: {
        'scan_type': scanType.toUpperCase(),
        'content': content,
        'filename': ?filename,
      },
    );
    return QuickScanResultModel.fromJson(response);
  }

  Future<QuickScanResultModel> quickScanUpload({
    required List<int> fileBytes,
    required String filename,
  }) async {
    final response = await _apiClient.uploadFile(
      ApiConfig.scannerUploadUrl,
      fileBytes: fileBytes,
      filename: filename,
    );
    return QuickScanResultModel.fromJson(response);
  }

  Future<InvestigationModel> promoteScan(
    QuickScanResultModel scanResult, {
    String? customTitle,
    String? customSummary,
  }) async {
    final response = await _apiClient.post(
      ApiConfig.scannerPromoteUrl,
      body: {
        'scan_id': scanResult.scanId,
        if (customTitle != null && customTitle.isNotEmpty) 'title': customTitle,
        if (customSummary != null && customSummary.isNotEmpty) 'summary': customSummary,
        'parsed_evidence': scanResult.parsedEvidence,
        'findings': scanResult.findings.map((f) => {
          'id': f.id,
          'type': f.type,
          'severity': f.severity,
          'confidence': f.confidence,
          'evidence': f.evidence,
          'explanation': f.explanation,
          'source': f.source,
          'related_indicators': f.relatedIndicators,
        }).toList(),
        'threat_score': scanResult.threatScore,
        'severity': scanResult.severity,
        'confidence': scanResult.confidence,
        'classification': scanResult.classification,
        'attack_types': scanResult.attackTypes,
      },
    );
    return InvestigationModel.fromJson(response);
  }
}
