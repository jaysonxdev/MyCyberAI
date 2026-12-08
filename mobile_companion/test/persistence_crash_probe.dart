import 'dart:io';
import 'storage_persistence_test.dart' show FaultFile;
import '../lib/services/storage_service.dart';

class CrashBeforeCommit extends FaultFile {
  CrashBeforeCommit(File file):super(file,'none');
  @override File renameSync(String target) {
    if(path.endsWith('.pending')) exit(77); // Deliberate bounded test-process exit, no external execution.
    return file.renameSync(target);
  }
}
void main() {
  IOOverrides.runZoned(() {
    final storage=OfflineStorageService();final previous=IOOverrides.current!;
    IOOverrides.runZoned(()=>storage.recordQuizScore('kali-001',99),createFile:(path)=>CrashBeforeCommit(previous.createFile(path)));
    exitCode=2;
  },socketConnect:(host,port,{sourceAddress,sourcePort=0,timeout})=>throw StateError('Network disabled'),
    socketStartConnect:(host,port,{sourceAddress,sourcePort=0})=>throw StateError('Network disabled'),
    serverSocketBind:(address,port,{backlog=0,v6Only=false,shared=false})=>throw StateError('Network disabled'));
}
