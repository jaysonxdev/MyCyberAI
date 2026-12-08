import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:crypto/crypto.dart';
import '../models/progress.dart';

/// Local learner records, never authorization/evidence or pairing credentials.
/// Reads fail visibly on corruption; only complete, flushed snapshots are published.
class OfflineStorageService {
  static Directory? _defaultDirectory;
  final Directory directory;
  final String profileId;
  late final File _file;
  static const _limit = 1000000;

  static void configureDefaultDirectory(Directory directory) {
    _defaultDirectory = directory;
  }

  static Directory _defaultPath() {
    if (_defaultDirectory != null) return _defaultDirectory!;
    final configured = Platform.environment['MYCYBERAI_MOBILE_DATA_DIR'];
    if (configured != null && configured.isNotEmpty) return Directory(configured);
    // Flutter startup must supply application-support storage, never a cache/cwd fallback.
    throw StateError('Application-support storage must be configured before startup');
  }

  OfflineStorageService({UserProfile? initialProfile, Directory? directory, String? profileId})
      : directory = directory ?? _defaultPath(),
        profileId = profileId ?? initialProfile?.profileId ?? 'local_companion_user' {
    if (this.profileId.isEmpty || this.profileId.length > 128 || utf8.decode(utf8.encode(this.profileId))!=this.profileId || this.profileId.codeUnits.any((c)=>c<32)) {
      throw ArgumentError('Invalid profile identifier');
    }
    if (initialProfile != null && initialProfile.profileId != this.profileId) throw ArgumentError('Profile mismatch');
    if(this.directory.path.startsWith(r'\\') || this.directory.path.startsWith('//')) throw ArgumentError('Network storage is disabled');
    final type = FileSystemEntity.typeSync(this.directory.path,followLinks:false);
    if (type == FileSystemEntityType.link) throw FileSystemException('Storage directory is a link');
    this.directory.createSync(recursive:true);
    final name = sha256.convert(utf8.encode(this.profileId)).toString();
    _file = File('${this.directory.path}${Platform.pathSeparator}$name.json');
    if (!_file.existsSync()) {
      _withLock(() {
        if (!_file.existsSync()) _write(initialProfile ?? UserProfile(profileId:this.profileId),0);
      });
    }
    _load();
  }

  void _regular(File file) {
    final type=FileSystemEntity.typeSync(file.path,followLinks:false);
    if(type != FileSystemEntityType.notFound && type != FileSystemEntityType.file) {
      throw FileSystemException('Unsafe storage entry',file.path);
    }
  }

  UserProfile _validated(Map<String,dynamic> raw) {
    const fields={'profile_id','last_active_lesson_id','progress_map','completed_exercise_ids','preferences','created_at','updated_at'};
    if(raw.length!=fields.length || !fields.every(raw.containsKey) || raw['profile_id']!=profileId ||
        raw['progress_map'] is! Map<String,dynamic> || raw['completed_exercise_ids'] is! List ||
        (raw['last_active_lesson_id']!=null && raw['last_active_lesson_id'] is! String)) {
      throw const FormatException('Malformed or mismatched profile');
    }
    for(final field in ['created_at','updated_at']) {
      if(raw[field] is! String || DateTime.tryParse(raw[field] as String)==null) throw const FormatException('Invalid profile date');
    }
    final progress=raw['progress_map'] as Map<String,dynamic>;
    if(progress.length>10000 || (raw['completed_exercise_ids'] as List).length>10000) throw const FormatException('Profile limit exceeded');
    for(final entry in progress.entries) {
      final v=entry.value;
      if(entry.key.isEmpty || entry.key.length>256 || v is! Map<String,dynamic> || v.length!=5 ||
          !['lesson_id','status','last_accessed','quiz_score_percent','is_bookmarked'].every(v.containsKey) ||
          v['lesson_id']!=entry.key || !LessonStatus.values.any((s)=>s.name==v['status']) ||
          v['last_accessed'] is! String || DateTime.tryParse(v['last_accessed'] as String)==null ||
          v['is_bookmarked'] is! bool || (v['quiz_score_percent']!=null &&
          (v['quiz_score_percent'] is! int || v['quiz_score_percent']<0 || v['quiz_score_percent']>100))) {
        throw const FormatException('Malformed lesson progress');
      }
    }
    for(final id in raw['completed_exercise_ids'] as List) {
      if(id is! String || id.isEmpty || id.length>256) throw const FormatException('Invalid exercise identifier');
    }
    final preferences=raw['preferences'];
    if(preferences is! Map<String,dynamic> || preferences.length!=5 ||
        !['dark_mode','font_scale','low_memory_mode','haptic_feedback','offline_cache_only'].every(preferences.containsKey) ||
        ['dark_mode','low_memory_mode','haptic_feedback','offline_cache_only'].any((k)=>preferences[k] is! bool) ||
        preferences['font_scale'] is! num || !(preferences['font_scale'] as num).isFinite ||
        preferences['font_scale']<0.5 || preferences['font_scale']>3.0) throw const FormatException('Invalid preferences');
    if(raw['last_active_lesson_id']!=null && !progress.containsKey(raw['last_active_lesson_id'])) throw const FormatException('Resume lesson missing from progress');
    return UserProfile.fromJson(raw);
  }

  (UserProfile,int) _load() {
    _regular(_file);
    if(!_file.existsSync() || _file.lengthSync()>_limit) throw const FormatException('Missing or oversized profile; original retained');
    final raw=jsonDecode(_file.readAsStringSync());
    if(raw is! Map<String,dynamic> || raw.length!=4 || raw['schema_version']!=1 ||
        raw['revision'] is! int || raw['revision']<0 || raw['payload'] is! String || raw['checksum'] is! String) {
      throw const FormatException('Unsupported or malformed storage version; original retained');
    }
    final text=raw['payload'] as String;
    if(sha256.convert(utf8.encode(text)).toString()!=raw['checksum']) throw const FormatException('Profile checksum mismatch; original retained');
    return (_validated(Map<String,dynamic>.from(jsonDecode(text) as Map)),raw['revision'] as int);
  }

  T _withLock<T>(T Function() action) {
    // Nonempty-directory rename is atomic and refuses replacement on supported native filesystems.
    // Unlike fcntl file locks, this also excludes concurrent isolates in the same Linux process.
    final lock=Directory('${_file.path}.lock');
    final attempt=Directory(directory.path).createTempSync('.profile-lock-');
    final marker=File('${attempt.path}${Platform.pathSeparator}owner');marker.writeAsStringSync('local transaction',flush:true);
    var acquired=false;
    try {
      final wait=Stopwatch()..start();
      while(!acquired) {
        try {attempt.renameSync(lock.path);acquired=true;}
        on FileSystemException {
          if(wait.elapsedMilliseconds>=2000) throw FileSystemException('Profile busy or interrupted transaction; no automatic lock takeover',lock.path);
          sleep(const Duration(milliseconds:5));
        }
      }
      return action();
    } finally {
      // Remove only this transaction's marker/directory, never user data or another owner's lock.
      final owned=acquired?lock:attempt;
      File('${owned.path}${Platform.pathSeparator}owner').deleteSync();owned.deleteSync();
    }
  }

  void _write(UserProfile profile,int revision) {
    final validated=_validated(profile.toJson());
    final payload=jsonEncode(validated.toJson());
    final text=jsonEncode({'schema_version':1,'revision':revision,'payload':payload,'checksum':sha256.convert(utf8.encode(payload)).toString()});
    if(utf8.encode(text).length>_limit) throw const FormatException('Profile exceeds storage limit');
    final random=Random.secure();
    final temp=File('${_file.path}.${List.generate(16,(_)=>random.nextInt(256).toRadixString(16).padLeft(2,'0')).join()}.pending');
    try {
      temp.writeAsStringSync(text,flush:true);
      _regular(_file);
      temp.renameSync(_file.path);
    } finally {
      if(temp.existsSync()) temp.deleteSync();
    }
  }

  void _change(void Function(UserProfile) change) => _withLock(() {
    final (profile,revision)=_load();change(profile);profile.updatedAt=DateTime.now();_write(profile,revision+1);
  });

  UserProfile get currentProfile => _load().$1;
  LessonProgress getOrCreateProgress(String lessonId) => currentProfile.progressMap[lessonId] ?? LessonProgress(lessonId:lessonId);
  LessonProgress _progress(UserProfile p,String id) {
    if(id.isEmpty || id.length>256) throw ArgumentError('Invalid lesson identifier');
    return p.progressMap.putIfAbsent(id,()=>LessonProgress(lessonId:id));
  }
  void markLessonStarted(String id) => _change((p) {
    final v=_progress(p,id);if(v.status==LessonStatus.notStarted)v.status=LessonStatus.inProgress;
    v.lastAccessed=DateTime.now();p.lastActiveLessonId=id;
  });
  void markLessonCompleted(String id) => _change((p) {final v=_progress(p,id);v.status=LessonStatus.completed;v.lastAccessed=DateTime.now();});
  void toggleBookmark(String id) => _change((p) {final v=_progress(p,id);v.isBookmarked=!v.isBookmarked;});
  void recordQuizScore(String id,int score) {
    if(score<0 || score>100) throw ArgumentError('Score outside 0..100');
    _change((p) {final v=_progress(p,id);v.quizScorePercent=score;if(score>=70)v.status=LessonStatus.completed;v.lastAccessed=DateTime.now();});
  }
  void recordExerciseCompleted(String id) => _change((p) {if(!p.completedExerciseIds.contains(id))p.completedExerciseIds.add(id);});
  List<String> getBookmarkedLessonIds() => currentProfile.progressMap.entries.where((e)=>e.value.isBookmarked).map((e)=>e.key).toList();
  String? getResumeLessonId() => currentProfile.lastActiveLessonId;
  void updatePreferences({bool? darkMode,bool? lowMemoryMode,bool? offlineCacheOnly}) => _change((p) {
    if(darkMode!=null)p.preferences.darkMode=darkMode;
    if(lowMemoryMode!=null)p.preferences.lowMemoryMode=lowMemoryMode;
    if(offlineCacheOnly!=null)p.preferences.offlineCacheOnly=offlineCacheOnly;
  });

  String exportProfileBundle() {
    final text=jsonEncode(currentProfile.toJson());
    return jsonEncode({'format_version':'2.0.0','exported_at':DateTime.now().toIso8601String(),
      'checksum':sha256.convert(utf8.encode(text)).toString(),'payload':text});
  }
  bool importProfileBundle(String bundle) {
    // Checksums detect accidental corruption, never authenticate learner claims.
    UserProfile profile;
    try {
      if(utf8.encode(bundle).length>_limit) return false;
      final raw=jsonDecode(bundle) as Map<String,dynamic>;
      final text=raw['payload'] as String;final bytes=utf8.encode(text);
      var checksum=sha256.convert(bytes).toString();
      if(raw['format_version']=='1.0.0') {
        var old=0;for(final byte in bytes) {old=(old+byte*31)&0x7fffffff;}checksum=old.toRadixString(16);
      } else if(raw['format_version']!='2.0.0') {return false;}
      if(checksum!=raw['checksum']) return false;
      profile=_validated(Map<String,dynamic>.from(jsonDecode(text) as Map));
    } on FormatException {return false;} on TypeError {return false;}
    _change((p) {
      p.lastActiveLessonId=profile.lastActiveLessonId;p.progressMap=profile.progressMap;
      p.completedExerciseIds=profile.completedExerciseIds;p.preferences=profile.preferences;p.createdAt=profile.createdAt;
    });
    return true;
  }
  void resetProgressSafely() => _change((p) {p.lastActiveLessonId=null;p.progressMap={};p.completedExerciseIds=[];});
}
