import 'package:flutter/material.dart';

enum NavigationTab {
  dashboard,
  investigations,
  scanner,
  threatIntel,
  reports,
  settings,
}

class NavigationProvider extends ChangeNotifier {
  NavigationTab _currentTab = NavigationTab.dashboard;

  NavigationTab get currentTab => _currentTab;

  void setTab(NavigationTab tab) {
    if (_currentTab != tab) {
      _currentTab = tab;
      notifyListeners();
    }
  }
}
