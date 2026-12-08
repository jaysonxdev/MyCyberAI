import 'dart:convert';
import 'dart:io';
import '../lib/services/storage_service.dart';

void main() {
  IOOverrides.runZoned(() {
    final storage=OfflineStorageService();final p=storage.currentProfile.progressMap['kali-001'];
    final pass=storage.getResumeLessonId()=='kali-001' && p?.quizScorePercent==95 && p?.isBookmarked==true;
    print(jsonEncode({'case':'separate-Dart-process-reload','pass':pass,'resume':storage.getResumeLessonId(),'score':p?.quizScorePercent,'bookmark':p?.isBookmarked}));
    exitCode=pass?0:1;
  },socketConnect:(host,port,{sourceAddress,sourcePort=0,timeout})=>throw StateError('Network disabled'),
    socketStartConnect:(host,port,{sourceAddress,sourcePort=0})=>throw StateError('Network disabled'),
    serverSocketBind:(address,port,{backlog=0,v6Only=false,shared=false})=>throw StateError('Network disabled'));
}
