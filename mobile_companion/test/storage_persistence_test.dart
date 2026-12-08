import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'package:crypto/crypto.dart';
import 'package:test/test.dart';
import '../lib/services/storage_service.dart';

class FaultFile implements File {
  final File file; final String stage;
  FaultFile(this.file,this.stage);
  @override String get path=>file.path;
  @override bool existsSync()=>file.existsSync();
  @override int lengthSync()=>file.lengthSync();
  @override String readAsStringSync({Encoding encoding=utf8})=>file.readAsStringSync(encoding:encoding);
  @override void writeAsStringSync(String text,{FileMode mode=FileMode.write,Encoding encoding=utf8,bool flush=false}) {
    if(path.endsWith('.pending') && stage=='write') throw FileSystemException('Injected interrupted write');
    file.writeAsStringSync(text,mode:mode,encoding:encoding,flush:flush);
    if(path.endsWith('.pending') && stage=='flush') throw FileSystemException('Injected failure after flush');
  }
  @override File renameSync(String target) {
    if(path.endsWith('.pending') && stage=='rename') throw FileSystemException('Injected rename failure');
    return file.renameSync(target);
  }
  @override void deleteSync({bool recursive=false})=>file.deleteSync(recursive:recursive);
  @override dynamic noSuchMethod(Invocation invocation)=>throw UnsupportedError('Unexpected test file operation');
}

void main() {
  File snapshot(Directory root,String id)=>File('${root.path}${Platform.pathSeparator}${sha256.convert(utf8.encode(id))}.json');
  Directory fresh()=>Directory.systemTemp.createTempSync('mycyberai-storage-case-');
  test('recreation restores multiple lessons, scores, bookmarks and exercises', () {
    final root=fresh();final s=OfflineStorageService(directory:root,profileId:'p');
    for(final id in ['kali-001','android-001','kali-002']) {s.markLessonStarted(id);s.recordQuizScore(id,80);s.toggleBookmark(id);}
    s.recordQuizScore('kali-001',96);s.recordExerciseCompleted('sim-inv-001');s.updatePreferences(darkMode:false);
    final restored=OfflineStorageService(directory:root,profileId:'p');
    expect(restored.getResumeLessonId(),'kali-002');expect(restored.getBookmarkedLessonIds().length,3);
    expect(restored.getOrCreateProgress('kali-001').quizScorePercent,96);
    expect(restored.currentProfile.completedExerciseIds,['sim-inv-001']);expect(restored.currentProfile.preferences.darkMode,isFalse);
  });
  test('stale instances reload before updating and getter mutations cannot overwrite disk', () {
    final root=fresh();final a=OfflineStorageService(directory:root,profileId:'p'),b=OfflineStorageService(directory:root,profileId:'p');
    a.markLessonStarted('a');b.markLessonStarted('b');a.toggleBookmark('a');
    expect(b.currentProfile.progressMap.keys,containsAll(['a','b']));expect(b.getOrCreateProgress('a').isBookmarked,isTrue);
    b.currentProfile.progressMap.clear();expect(a.currentProfile.progressMap.length,2);
  });
  test('write, flush and atomic rename failures preserve exact committed bytes', () {
    for(final stage in ['write','flush','rename']) {
      final root=fresh();final s=OfflineStorageService(directory:root,profileId:'p');s.recordQuizScore('lesson',73);
      final original=snapshot(root,'p').readAsStringSync();final previous=IOOverrides.current!;
      expect(()=>IOOverrides.runZoned(()=>s.recordQuizScore('lesson',99),createFile:(path)=>FaultFile(previous.createFile(path),stage)),throwsA(isA<FileSystemException>()));
      expect(snapshot(root,'p').readAsStringSync(),original);
      expect(OfflineStorageService(directory:root,profileId:'p').getOrCreateProgress('lesson').quizScorePercent,73);
    }
  });
  test('orphan interrupted writes are never promoted', () {
    final root=fresh();final s=OfflineStorageService(directory:root,profileId:'p');s.recordQuizScore('lesson',73);
    final orphan=File('${snapshot(root,'p').path}.orphan.pending')..writeAsStringSync('{incomplete');
    expect(OfflineStorageService(directory:root,profileId:'p').getOrCreateProgress('lesson').quizScorePercent,73);
    expect(orphan.readAsStringSync(),'{incomplete');
  });
  test('stale lock preserves readable data and refuses automatic takeover', () {
    final root=fresh();final s=OfflineStorageService(directory:root,profileId:'p');s.recordQuizScore('lesson',73);
    final lock=Directory('${snapshot(root,'p').path}.lock')..createSync();File('${lock.path}/owner').writeAsStringSync('interrupted transaction');
    final restored=OfflineStorageService(directory:root,profileId:'p');expect(restored.getOrCreateProgress('lesson').quizScorePercent,73);
    expect(()=>restored.recordQuizScore('lesson',99),throwsA(isA<FileSystemException>()));
    expect(lock.existsSync(),isTrue);expect(restored.getOrCreateProgress('lesson').quizScorePercent,73);
  });
  test('corruption and future schema do not reset, replace or silently recover', () {
    for(final text in ['{truncated','[]',jsonEncode({'schema_version':99}),jsonEncode({'schema_version':1,'revision':0,'payload':'{}','checksum':'invented'})]) {
      final root=fresh();final s=OfflineStorageService(directory:root,profileId:'p');s.markLessonStarted('old');final f=snapshot(root,'p')..writeAsStringSync(text);
      expect(()=>OfflineStorageService(directory:root,profileId:'p'),throwsA(anything));expect(f.readAsStringSync(),text);
      expect(()=>s.toggleBookmark('old'),throwsA(anything));expect(f.readAsStringSync(),text);
    }
  });
  test('valid checksum does not excuse malformed profile fields', () {
    final root=fresh();final s=OfflineStorageService(directory:root,profileId:'p');s.recordQuizScore('lesson',80);
    final f=snapshot(root,'p');final valid=f.readAsStringSync();
    for(final fault in ['status','score','missing','identity']) {
      final outer=jsonDecode(valid) as Map<String,dynamic>;final profile=jsonDecode(outer['payload'] as String) as Map<String,dynamic>;
      final lesson=(profile['progress_map'] as Map)['lesson'] as Map;
      if(fault=='status')lesson['status']='unexpected';if(fault=='score')lesson['quiz_score_percent']=999;
      if(fault=='missing')lesson.remove('is_bookmarked');if(fault=='identity')profile['profile_id']='other';
      outer['payload']=jsonEncode(profile);outer['checksum']=sha256.convert(utf8.encode(outer['payload'] as String)).toString();f.writeAsStringSync(jsonEncode(outer));
      final corrupted=f.readAsStringSync();expect(()=>OfflineStorageService(directory:root,profileId:'p'),throwsA(anything));expect(f.readAsStringSync(),corrupted);
    }
  });
  test('current schema reloads and legacy export format is explicitly importable', () {
    final root=fresh();final s=OfflineStorageService(directory:root,profileId:'p');s.recordQuizScore('lesson',88);
    final payload=jsonEncode(s.currentProfile.toJson());var sum=0;for(final b in utf8.encode(payload)){sum=(sum+b*31)&0x7fffffff;}
    final legacy=jsonEncode({'format_version':'1.0.0','payload':payload,'checksum':sum.toRadixString(16)});
    expect(s.importProfileBundle(legacy),isTrue);expect(s.importProfileBundle(s.exportProfileBundle()),isTrue);
    expect(OfflineStorageService(directory:root,profileId:'p').getOrCreateProgress('lesson').quizScorePercent,88);
  });
  test('profile identities and imports are isolated without overwriting existing data', () {
    final root=fresh();final a=OfflineStorageService(directory:root,profileId:'a'),b=OfflineStorageService(directory:root,profileId:'b');
    a.recordQuizScore('a',90);b.recordQuizScore('b',70);final before=snapshot(root,'b').readAsStringSync();
    expect(b.importProfileBundle(a.exportProfileBundle()),isFalse);expect(snapshot(root,'b').readAsStringSync(),before);
    expect(a.currentProfile.progressMap.keys,['a']);expect(b.currentProfile.progressMap.keys,['b']);
  });
  test('concurrent isolates merge independent updates without lost progress', () async {
    final root=fresh();OfflineStorageService(directory:root,profileId:'p');final path=root.path;
    await Future.wait(List.generate(12,(i)=>Isolate.run(()=>IOOverrides.runZoned(() {
      final s=OfflineStorageService(directory:Directory(path),profileId:'p');s.recordQuizScore('lesson-$i',80+i);s.toggleBookmark('lesson-$i');
    },socketConnect:(host,port,{sourceAddress,sourcePort=0,timeout})=>throw StateError('Network disabled'),
      socketStartConnect:(host,port,{sourceAddress,sourcePort=0})=>throw StateError('Network disabled'),
      serverSocketBind:(address,port,{backlog=0,v6Only=false,shared=false})=>throw StateError('Network disabled')))));
    final s=OfflineStorageService(directory:root,profileId:'p');expect(s.currentProfile.progressMap.length,12);expect(s.getBookmarkedLessonIds().length,12);
    for(var i=0;i<12;i++){expect(s.getOrCreateProgress('lesson-$i').quizScorePercent,80+i);}
  });
  test('network storage and malformed profile identities fail before file access', () {
    expect(()=>OfflineStorageService(directory:Directory('//untrusted-server/profiles')),throwsA(isA<ArgumentError>()));
    expect(()=>OfflineStorageService(directory:fresh(),profileId:String.fromCharCode(0xd800)),throwsA(isA<ArgumentError>()));
  });

}
