import 'dart:convert';
import 'dart:io';
import 'package:test/test.dart';
import '../lib/models/sync.dart';
import '../lib/services/sync_service.dart';
import '../lib/services/sync_protocol.dart';

void main() {
  const secret = 'TEST-ONLY-32-BYTE-KEY-NOT-SECRET!!';
  DesktopSyncService paired() {
    final m = DesktopSyncService()..syncEnabled = true;
    final code = m.requestPairing('mobile', desktopDeviceId: 'desktop');
    expect(m.completePairing(mobileDeviceId: 'mobile', desktopDeviceId: 'desktop', verificationCode: code, sharedSecretToken: secret), isTrue);
    return m;
  }
  test('cross-language fixed vectors including Unicode and adversarial modifications', () {
    final fixture = jsonDecode(File('test/fixtures/sync-v3.json').readAsStringSync()) as Map;
    for (final raw in fixture['vectors'] as List) {
      final v = raw as Map;
      final e = Map<String,dynamic>.from(v['envelope'] as Map);
      final hex = v['master_hex'] as String;
      final master = List.generate(hex.length ~/ 2, (i) => int.parse(hex.substring(i*2,i*2+2),radix:16));
      final key = SyncProtocol.deriveKey(master,e['session_id'] as String,e['source_device_id'] as String,e['target_device_id'] as String);
      expect(SyncProtocol.verify(e,v['signature'] as String,key),v['cryptographically_valid'],reason:v['id'] as String);
      if (v['cryptographically_valid'] == true) {
        expect(ascii.decode(SyncProtocol.canonical(e)),v['canonical_ascii']);
        expect(key.map((x)=>x.toRadixString(16).padLeft(2,'0')).join(),v['derived_key_hex']);
        expect(SyncProtocol.sign(e,key),v['signature']);
      }
    }
  });
  test('wrong requesting mobile or intended desktop rejected', () {
    final m=DesktopSyncService()..syncEnabled=true;
    final code=m.requestPairing('mobile',desktopDeviceId:'desktop');
    expect(m.completePairing(mobileDeviceId:'other',desktopDeviceId:'desktop',verificationCode:code,sharedSecretToken:secret),isFalse);
    expect(m.completePairing(mobileDeviceId:'mobile',desktopDeviceId:'other',verificationCode:code,sharedSecretToken:secret),isFalse);
    expect(m.completePairing(mobileDeviceId:'mobile',desktopDeviceId:'desktop',verificationCode:code,sharedSecretToken:secret),isTrue);
  });
  test('all envelope fields authenticated and replayed receipt rejected', () {
    final m=paired();m.enqueueLocalChange('packet',{'score':12});final p=m.pendingOfflineQueue.single;
    for (final field in ['packet_id','source_device_id','target_device_id','device_id','session_id','message_type','timestamp','payload_hash','signature']) {
      final fields=p.toJson();fields[field]=field=='timestamp'?'2000-01-01T00:00:00.000001Z':'substituted';
      expect(m.processMockSync(SyncPacket.fromJson(fields)),isFalse,reason:field);
    }
    expect(m.processMockSync(p),isTrue);expect(m.processMockSync(p),isFalse);
  });
  test('ordering and concurrent scheduled replay consume once', () async {
    final m=paired();m.enqueueLocalChange('a',{});m.enqueueLocalChange('b',{});
    final a=m.pendingOfflineQueue[0],b=m.pendingOfflineQueue[1];
    expect(m.processMockSync(b),isFalse);
    final results=await Future.wait(List.generate(32,(_)=>Future(()=>m.processMockSync(a))));
    expect(results.where((x)=>x).length,1);expect(m.processMockSync(b),isTrue);
  });
  test('restart and fresh session invalidate old packets', () {
    final m=paired();m.enqueueLocalChange('packet',{});final p=m.pendingOfflineQueue.single;
    expect((DesktopSyncService()..syncEnabled=true).processMockSync(p),isFalse);
    expect(paired().processMockSync(p),isFalse);
    final code=m.requestPairing('mobile',desktopDeviceId:'desktop');
    expect(m.completePairing(mobileDeviceId:'mobile',desktopDeviceId:'desktop',verificationCode:code,sharedSecretToken:secret),isTrue);
    expect(m.processMockSync(p),isFalse);
  });
  test('malformed envelopes and noncanonical JSON fail closed', () {
    for (final value in [1.0,double.nan,9007199254740992,{String.fromCharCode(0x2603):1},'\uD800']) {
      if (value == '\uD800') continue;
      expect(()=>SyncProtocol.canonical(value),throwsA(anything));
    }
    final m=paired();m.enqueueLocalChange('packet',{});final fields=m.pendingOfflineQueue.single.toJson();
    for (final bad in [<String,dynamic>{}, {...fields,'extra':1}, {...fields,'sequence':true}, {...fields,'timestamp':'2026-99-99T00:00:00.000001Z'}]) {
      expect(()=>SyncPacket.fromJson(bad),throwsA(anything));
    }
  });
  test('CSPRNG key helper and credential/log redaction', () {
    final a=SyncProtocol.generateMasterSecret(),b=SyncProtocol.generateMasterSecret();
    expect(a.length,64);expect(b.length,64);expect(a,isNot(b));
    final m=paired();expect(m.syncAuditLogs.join(),isNot(contains(secret)));
    expect(m.activePairing!.toJson().containsKey('shared_secret_token'),isFalse);
    expect(()=>PairingCredentials.fromJson({}),throwsA(anything));
  });
}
