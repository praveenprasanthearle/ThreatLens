import '../config/api_config.dart';
import '../models/intel_model.dart';
import 'api_client.dart';

class IntelService {
  final ApiClient _apiClient;

  IntelService({ApiClient? apiClient}) : _apiClient = apiClient ?? ApiClient();

  Future<ThreatIntelLookupModel> lookup(String query) async {
    final response = await _apiClient.get(ApiConfig.threatIntelLookupUrl(query));
    return ThreatIntelLookupModel.fromJson(response);
  }
}
