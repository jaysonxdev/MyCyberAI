"""Standalone mock pairing checks. No devices, transport, sockets or network are used."""
import json,unittest
from mycyberai.mobile_companion.sync import DesktopSyncManager

class MobileSecurityPreflight(unittest.TestCase):
 def manager(self):
  manager=DesktopSyncManager();manager.sync_enabled=True
  code=manager.request_pairing('synthetic-mobile-A');manager.confirm_user_authorization('synthetic-mobile-A')
  return manager,code
 def paired(self):
  manager,code=self.manager();self.assertTrue(manager.complete_pairing('synthetic-mobile-A','synthetic-desktop',code,'TEST-ONLY-SECRET-NOT-A-REAL-DEVICE'));return manager
 def observed(self,case,value):print('OBSERVATION '+json.dumps({'case':case,'actual':value,'transport':'MOCK_ONLY_NO_NETWORK'}))
 def test_pairing_is_bound_to_the_requested_device(self):
  manager,code=self.manager();accepted=manager.complete_pairing('synthetic-intruder-B','synthetic-desktop',code,'TEST-ONLY-SECRET-NOT-A-REAL-DEVICE');self.observed('wrong-device-pairing',{'accepted':accepted,'requested_device':'synthetic-mobile-A','submitted_device':'synthetic-intruder-B','state':manager.state.value});self.assertFalse(accepted,'Correct code must not authorize a different requesting device')
 def test_repeated_authenticated_packet_is_rejected(self):
  manager=self.paired();packet=manager.enqueue_offline_change('synthetic-packet-1',{'lesson_id':'fixture','status':'in_progress'});self.assertTrue(manager.process_mock_sync(packet));accepted_again=manager.process_mock_sync(packet);self.observed('packet-replay',{'accepted_again':accepted_again,'packet_id':packet.packet_id});self.assertFalse(accepted_again,'An authenticated packet must be single-use')
 def test_packet_authentication_binds_destination_and_identity(self):
  manager=self.paired();packet=manager.enqueue_offline_change('synthetic-packet-2',{'lesson_id':'fixture'});forged=packet.model_copy(update={'target_device_id':'unrelated-target','source_device_id':'unrelated-source','packet_id':'substituted-id'});accepted=manager.process_mock_sync(forged);self.observed('unsigned-packet-headers',{'accepted':accepted,'target':forged.target_device_id,'source':forged.source_device_id,'packet_id':forged.packet_id});self.assertFalse(accepted,'Payload HMAC alone must not authorize substituted packet identities or recipients')
