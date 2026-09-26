import '../config/api_config.dart';
import '../models/investigation_model.dart';
import '../models/finding_model.dart';
import '../models/scan_result_model.dart';
import 'api_client.dart';

class InvestigationService {
  final ApiClient _apiClient;

  InvestigationService({ApiClient? apiClient}) : _apiClient = apiClient ?? ApiClient();

  Future<InvestigationModel> createInvestigation({
    required String title,
    String? summary,
  }) async {
    final response = await _apiClient.post(
      ApiConfig.investigationsUrl,
      body: {
        'title': title.trim(),
        if (summary != null) 'summary': summary.trim(),
      },
    );
    return InvestigationModel.fromJson(response);
  }

  Future<List<InvestigationModel>> listInvestigations({
    int skip = 0,
    int limit = 50,
    String? status,
  }) async {
    String url = '${ApiConfig.investigationsUrl}?skip=$skip&limit=$limit';
    if (status != null) {
      url += '&status=$status';
    }
    final response = await _apiClient.get(url);
    if (response is Map<String, dynamic> && response.containsKey('items')) {
      final List<dynamic> items = response['items'];
      return items.map((i) => InvestigationModel.fromJson(i)).toList();
    }
    return [];
  }

  Future<InvestigationModel> getInvestigation(String id) async {
    final response = await _apiClient.get(ApiConfig.investigationDetailUrl(id));
    return InvestigationModel.fromJson(response);
  }

  Future<List<FindingModel>> getFindings(String investigationId, {String? severity}) async {
    String url = ApiConfig.investigationFindingsUrl(investigationId);
    if (severity != null) {
      url += '?severity=$severity';
    }
    final response = await _apiClient.get(url);
    if (response is Map<String, dynamic> && response.containsKey('items')) {
      final List<dynamic> items = response['items'];
      return items.map((f) => FindingModel.fromJson(f)).toList();
    }
    return [];
  }

  Future<InvestigationModel> runAnalysis(String investigationId) async {
    await _apiClient.post(
      ApiConfig.investigationAnalyzeUrl(investigationId),
      body: {},
    );
    return await getInvestigation(investigationId);
  }

  Future<IncidentReportModel> getIncidentReport(String investigationId) async {
    final response = await _apiClient.get(ApiConfig.investigationReportUrl(investigationId));
    return IncidentReportModel.fromJson(response);
  }

  Future<bool> deleteInvestigation(String id) async {
    try {
      await _apiClient.delete(ApiConfig.investigationDetailUrl(id));
      return true;
    } catch (_) {
      return false;
    }
  }
}
