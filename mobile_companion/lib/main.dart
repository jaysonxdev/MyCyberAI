import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';
import 'services/curriculum_service.dart';
import 'services/storage_service.dart';
import 'services/simulation_service.dart';
import 'services/sync_service.dart';
import 'screens/home_screen.dart';
import 'screens/learning_paths_screen.dart';
import 'screens/simulated_exercises_screen.dart';
import 'screens/progress_screen.dart';
import 'screens/settings_screen.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    OfflineStorageService.configureDefaultDirectory(await getApplicationSupportDirectory());
    // Validate storage before constructing the learning UI; never reset on load failure.
    OfflineStorageService();
    runApp(const MyCyberAIMobileApp());
  } catch (_) {
    runApp(const MaterialApp(home: Scaffold(body: Center(child: Text(
      'Learning storage could not be opened. Existing data was preserved. Close the app and inspect storage; no progress was reset.')))));
  }
}

class MyCyberAIMobileApp extends StatefulWidget {
  const MyCyberAIMobileApp({Key? key}) : super(key: key);

  @override
  State<MyCyberAIMobileApp> createState() => _MyCyberAIMobileAppState();
}

class _MyCyberAIMobileAppState extends State<MyCyberAIMobileApp> {
  final CurriculumService curriculumService = CurriculumService();
  final OfflineStorageService storageService = OfflineStorageService();
  final SimulationService simulationService = SimulationService();
  final DesktopSyncService syncService = DesktopSyncService();

  int _currentIndex = 0;

  @override
  Widget build(BuildContext context) {
    final screens = [
      HomeScreen(
        curriculumService: curriculumService,
        storageService: storageService,
        onNavigateToTracks: () => setState(() => _currentIndex = 1),
        onNavigateToSims: () => setState(() => _currentIndex = 2),
      ),
      LearningPathsScreen(
        curriculumService: curriculumService,
        storageService: storageService,
      ),
      SimulatedExercisesScreen(
        simulationService: simulationService,
        storageService: storageService,
      ),
      ProgressScreen(
        curriculumService: curriculumService,
        storageService: storageService,
      ),
      SettingsScreen(
        storageService: storageService,
        syncService: syncService,
      ),
    ];

    return MaterialApp(
      title: 'MyCyberAI Mobile Companion',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: const Color(0xFF0B1019),
        primaryColor: const Color(0xFF00E5FF),
        colorScheme: const ColorScheme.dark(
          primary: Color(0xFF00E5FF),
          secondary: Color(0xFF10B981),
          surface: Color(0xFF151D2A),
          background: Color(0xFF0B1019),
        ),
        appBarTheme: const AppBarTheme(
          backgroundColor: Color(0xFF151D2A),
          elevation: 0,
        ),
      ),
      home: Scaffold(
        body: SafeArea(child: screens[_currentIndex]),
        bottomNavigationBar: BottomNavigationBar(
          currentIndex: _currentIndex,
          onTap: (index) => setState(() => _currentIndex = index),
          backgroundColor: const Color(0xFF151D2A),
          selectedItemColor: const Color(0xFF00E5FF),
          unselectedItemColor: const Color(0xFF64748B),
          type: BottomNavigationBarType.fixed,
          items: const [
            BottomNavigationBarItem(icon: Icon(Icons.home), label: 'Home'),
            BottomNavigationBarItem(icon: Icon(Icons.school), label: 'Lessons'),
            BottomNavigationBarItem(icon: Icon(Icons.terminal), label: 'Sim Labs'),
            BottomNavigationBarItem(icon: Icon(Icons.bar_chart), label: 'Progress'),
            BottomNavigationBarItem(icon: Icon(Icons.settings), label: 'Settings'),
          ],
        ),
      ),
    );
  }
}
