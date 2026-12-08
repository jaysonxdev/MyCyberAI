// Independent Phase14 acceptance gate: no devices, network or test expectations altered.
import 'dart:convert';
import 'dart:io';
import '../lib/services/storage_service.dart';

void main() {
  IOOverrides.runZoned(() {
    // This is the exact default constructor used by main.dart at startup.
    final before = OfflineStorageService();
    before.markLessonStarted('kali-001');
    before.recordQuizScore('kali-001', 95);
    before.toggleBookmark('kali-001');
    final after = OfflineStorageService();
    final progress = after.currentProfile.progressMap['kali-001'];
    final retained = after.getResumeLessonId() == 'kali-001' &&
        progress?.quizScorePercent == 95 && progress?.isBookmarked == true;
    print(jsonEncode({'case':'M14-05-learning-progress-persistence',
      'expected_resume':'kali-001','actual_resume':after.getResumeLessonId(),
      'expected_score':95,'actual_score':progress?.quizScorePercent,
      'expected_bookmark':true,'actual_bookmark':progress?.isBookmarked,
      'pass':retained,'scope':'fresh storage instance matching app startup; not real Android process restart',
      'actual_devices':false,'actual_network':false}));
    exitCode = retained ? 0 : 1;
  }, socketConnect:(host,port,{sourceAddress,sourcePort=0,timeout})=>throw StateError('Network disabled'),
     socketStartConnect:(host,port,{sourceAddress,sourcePort=0})=>throw StateError('Network disabled'),
     serverSocketBind:(address,port,{backlog=0,v6Only=false,shared=false})=>throw StateError('Network disabled'));
}
