import 'package:flutter/material.dart';
import 'package:provider/provider.dart';
import 'providers/auth_provider.dart';
import 'providers/dashboard_provider.dart';
import 'providers/navigation_provider.dart';
import 'screens/auth_screen.dart';
import 'screens/main_shell.dart';
import 'theme/threat_lens_theme.dart';
import 'theme/threat_lens_colors.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const ThreatLensApp());
}

class ThreatLensApp extends StatelessWidget {
  const ThreatLensApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MultiProvider(
      providers: [
        ChangeNotifierProvider(create: (_) => AuthProvider()..checkAuth()),
        ChangeNotifierProvider(create: (_) => DashboardProvider()),
        ChangeNotifierProvider(create: (_) => NavigationProvider()),
      ],
      child: MaterialApp(
        title: 'ThreatLens — AI-Powered Email Threat Detection & Forensics',
        debugShowCheckedModeBanner: false,
        theme: ThreatLensTheme.lightTheme,
        darkTheme: ThreatLensTheme.darkTheme,
        themeMode: ThemeMode.light,
        home: const AuthGuard(),
      ),
    );
  }
}

class AuthGuard extends StatelessWidget {
  const AuthGuard({super.key});

  @override
  Widget build(BuildContext context) {
    final authProvider = context.watch<AuthProvider>();

    switch (authProvider.status) {
      case AuthStatus.initial:
      case AuthStatus.authenticating:
        return const Scaffold(
          backgroundColor: ThreatLensColors.background,
          body: Center(
            child: CircularProgressIndicator(
              color: ThreatLensColors.primaryGold,
            ),
          ),
        );
      case AuthStatus.authenticated:
        return const MainShell();
      case AuthStatus.unauthenticated:
      case AuthStatus.error:
        return const AuthScreen();
    }
  }
}
