import 'dart:convert';
import 'dart:io';
import 'package:test_api/src/backend/declarer.dart';
import 'package:test_api/src/backend/group.dart';
import 'package:test_api/src/backend/test.dart' as backend;
import 'package:test_api/src/backend/suite.dart';
import 'package:test_api/src/backend/runtime.dart';
import 'package:test_api/src/backend/suite_platform.dart';
import 'curriculum_test.dart' as curriculum;
import 'simulation_test.dart' as simulation;
import 'storage_test.dart' as storage;
import 'sync_test.dart' as sync;
import 'sync_security_test.dart' as security;
import '../lib/services/storage_service.dart';
import 'storage_persistence_test.dart' as persistence;

Future<void> main() async {
  await IOOverrides.runZoned(() async {
    var passed=0,failed=0,skipped=0;
    for(final declare in [curriculum.main,simulation.main,storage.main,sync.main,security.main,persistence.main]) {
      final d=Declarer();d.declare(declare);final group=d.build();
      final suite=Suite(group,SuitePlatform(Runtime.vm));
      Future<void> run(Group g,List<Group> parents) async {
        if(g.setUpAll!=null || g.tearDownAll!=null) throw StateError('Unsupported suite-level hook: refuse to skip it');
        for(final entry in g.entries) {
          if(entry is Group) {await run(entry,[...parents,g]);continue;}
          final t=entry as backend.Test;
          if(t.metadata.skip) {skipped++;continue;}
          final base=Platform.environment['MYCYBERAI_MOBILE_TEST_ROOT'];
          final data=base==null?Directory.systemTemp.createTempSync('mycyberai-test-'):Directory(base).createTempSync('case-');
          OfflineStorageService.configureDefaultDirectory(data);
          final live=t.load(suite,groups:[...parents,g]);
          final errors=live.onError.listen((error)=>stderr.writeln(error));
          await live.run();
          if(live.state.result.isPassing) {passed++;} else {failed++;stderr.writeln('FAIL: ${t.name}');}
          await errors.cancel();await live.close();
        }
      }
      await run(suite.group,[]);
    }
    print(jsonEncode({'passed':passed,'failed':failed,'skipped':skipped,'network':'socket connect/bind denied','actual_inference':false}));
    exitCode=failed==0 && skipped==0 ? 0 : 1;
  },socketConnect:(host,port,{sourceAddress,sourcePort=0,timeout})=>throw StateError('Network disabled'),
    socketStartConnect:(host,port,{sourceAddress,sourcePort=0})=>throw StateError('Network disabled'),
    serverSocketBind:(address,port,{backlog=0,v6Only=false,shared=false})=>throw StateError('Network disabled'));
}
