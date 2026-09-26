import '../config/api_config.dart';
import '../models/dashboard_stats_model.dart';
import 'api_client.dart';

class DashboardService {
  final ApiClient _apiClient;

  DashboardService({ApiClient? apiClient}) : _apiClient = apiClient ?? ApiClient();

  Future<DashboardStatsModel> getStats() async {
    final response = await _apiClient.get(ApiConfig.dashboardStatsUrl);
    return DashboardStatsModel.fromJson(response);
  }
}
