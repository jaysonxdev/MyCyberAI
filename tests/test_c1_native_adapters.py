"""Win32 ABI doubles only: NO credential prompt, logon, DPAPI or real keys."""
import ctypes as C
from ctypes import wintypes as W
import io
from pathlib import Path
import unittest
from unittest.mock import patch
from tools.qwen_eval import owner_presence as owner, key_custody as keys


class Fn:
    def __init__(self,fn):self.fn=fn;self.calls=[]
    def __call__(self,*a):self.calls.append(a);return self.fn(*a)


class NativeOwnerABIDouble(unittest.TestCase):
    def setup_api(self,*,domain='TESTPC',valid=True,same_sid=True,session=True,cancel=False):
        self.buffers=[];self.closed=[];self.freed=[];self.pack=C.create_string_buffer(b'UNIT_CREDENTIAL_BUFFER'*3)
        class Obj:pass
        kernel=Obj();adv=Obj();ui=Obj();ole=Obj();guard=Obj()
        def session_id(pid,out):C.cast(out,C.POINTER(W.DWORD))[0]=1;return True
        kernel.ProcessIdToSessionId=Fn(session_id)
        kernel.WTSGetActiveConsoleSessionId=Fn(lambda:1 if session else 2)
        def computer(buf,size):buf.value='TESTPC';return True
        kernel.GetComputerNameW=Fn(computer)
        def prompt(info,error,package,raw,n,out,size,save,flags):
            if cancel:return 1223
            C.cast(out,C.POINTER(C.c_void_p))[0]=C.addressof(self.pack)
            C.cast(size,C.POINTER(W.ULONG))[0]=C.sizeof(self.pack)
            return 0
        ui.CredUIPromptForWindowsCredentialsW=Fn(prompt)
        def unpack(flags,raw,size,user,un,dom,dn,pw,pn):
            for length,value in [(un,32),(dn,32),(pn,32)]:C.cast(length,C.POINTER(W.DWORD))[0]=value
            if user is None:return False
            user.value='owner';dom.value=domain;pw.value='UNIT_FAKE_PASSWORD'
            self.buffers=[user,dom,pw];return True
        ui.CredUnPackAuthenticationBufferW=Fn(unpack)
        def logon(user,domain,password,kind,provider,out):
            if valid:C.cast(out,C.POINTER(W.HANDLE))[0]=77
            return valid
        adv.LogonUserW=Fn(logon)
        ole.CoTaskMemFree=Fn(lambda pointer:self.freed.append(pointer.value))
        guard.k=kernel;guard.a=adv;guard.identity=lambda:{'sid':'S-owner'}
        guard.close=lambda token:self.closed.append(token.value)
        def info(token,kind,buf,n,needed):
            C.cast(needed,C.POINTER(W.DWORD))[0]=C.sizeof(C.c_void_p)
            if buf is not None:C.c_void_p.from_buffer(buf).value=123
            return True
        guard.info=info;guard.sid=lambda ptr:'S-owner' if same_sid else 'S-other'
        def dll(name,**kw):return {'credui':ui,'ole32':ole}[name]
        return guard,ui,adv,dll
    def invoke(self,**options):
        guard,ui,adv,dll=self.setup_api(**options)
        with patch('deployment.teacher_candidate.windows_integrity.WindowsIntegrity',return_value=guard),patch.object(C,'WinDLL',side_effect=dll):
            result=owner._native_reauthenticate('issue',Path('C:/private/test'),'a'*64,'b'*64)
        return result,ui,adv
    def test_valid_native_account_identity_and_action_scope(self):
        result,ui,adv=self.invoke();self.assertEqual(result,('S-owner',1))
        self.assertEqual(len(adv.LogonUserW.calls),1)
        self.assertTrue(all(not b.value for b in self.buffers))
        self.assertEqual(bytes(self.pack),b'\0'*C.sizeof(self.pack))
        self.assertEqual(self.closed,[77]);self.assertEqual(len(self.freed),1)
    def test_wrong_owner_identity_fails_and_buffers_clear(self):
        with self.assertRaises(PermissionError):self.invoke(same_sid=False)
        self.assertTrue(all(not b.value for b in self.buffers));self.assertEqual(self.closed,[77])
    def test_bad_windows_credential_fails_and_buffers_clear(self):
        with self.assertRaises(PermissionError):self.invoke(valid=False)
        self.assertTrue(all(not b.value for b in self.buffers));self.assertEqual(len(self.freed),1)
    def test_nonlocal_domain_never_reaches_logon(self):
        guard,ui,adv,dll=self.setup_api(domain='unapproved.example')
        with patch('deployment.teacher_candidate.windows_integrity.WindowsIntegrity',return_value=guard),patch.object(C,'WinDLL',side_effect=dll):
            with self.assertRaises(PermissionError):owner._native_reauthenticate('issue',Path('C:/private/test'),'a'*64,'b'*64)
        self.assertFalse(adv.LogonUserW.calls);self.assertTrue(all(not b.value for b in self.buffers))
    def test_inactive_console_never_opens_credential_ui(self):
        guard,ui,adv,dll=self.setup_api(session=False)
        with patch('deployment.teacher_candidate.windows_integrity.WindowsIntegrity',return_value=guard),patch.object(C,'WinDLL',side_effect=dll) as loader:
            with self.assertRaises(PermissionError):owner._native_reauthenticate('issue',Path('C:/private/test'),'a'*64,'b'*64)
        loader.assert_not_called()
    def test_cancelled_prompt_never_validates_credentials(self):
        guard,ui,adv,dll=self.setup_api(cancel=True)
        with patch('deployment.teacher_candidate.windows_integrity.WindowsIntegrity',return_value=guard),patch.object(C,'WinDLL',side_effect=dll):
            with self.assertRaises(PermissionError):owner._native_reauthenticate('issue',Path('C:/private/test'),'a'*64,'b'*64)
        self.assertFalse(adv.LogonUserW.calls)
    def test_presence_metadata_fresh_and_not_reusable_input(self):
        with owner.credential_ui_requested(True),patch.object(owner.sys.stdin,'isatty',return_value=True),patch.object(owner.sys.stderr,'isatty',return_value=True),patch.object(owner,'_native_reauthenticate',return_value=('S-owner',1)) as native:
            one=owner.require_owner('create',Path('C:/private/test'),'a'*64)
            two=owner.require_owner('issue',Path('C:/private/test'),'b'*64)
        self.assertEqual(native.call_count,2);self.assertNotEqual(one['challenge'],two['challenge'])
        self.assertEqual(two['readiness_sha256'],'b'*64);self.assertEqual(two['action'],'issue')


class NativeKeyABIDouble(unittest.TestCase):
    def test_dpapi_uses_user_scope_entropy_and_clears_native_buffers(self):
        output=C.create_string_buffer(b'UNIT_OPAQUE_BLOB');captured=[];freed=[]
        def protect(incoming,description,aad,reserved,prompt,flags,out):
            class Blob(C.Structure):_fields_=[('size',W.DWORD),('data',C.POINTER(C.c_ubyte))]
            source=C.cast(incoming,C.POINTER(Blob)).contents;entropy=C.cast(aad,C.POINTER(Blob)).contents
            captured.append((source,entropy,flags))
            target=C.cast(out,C.POINTER(Blob));target.contents.size=C.sizeof(output);target.contents.data=C.cast(output,C.POINTER(C.c_ubyte))
            return True
        class Obj:pass
        crypt=Obj();kernel=Obj();crypt.CryptProtectData=Fn(protect)
        kernel.LocalFree=Fn(lambda pointer:freed.append(pointer))
        with patch.object(keys.sys.stdin,'isatty',return_value=True),patch.object(keys.sys.stderr,'isatty',return_value=True),patch.object(C,'WinDLL',side_effect=lambda name,**kw:crypt if name=='crypt32' else kernel):
            result=keys.transform(b'S'*32,b'UNIT_CONTEXT')
        self.assertEqual(result,b'UNIT_OPAQUE_BLOB\0');self.assertEqual(captured[0][2],1)
        self.assertEqual(C.string_at(captured[0][0].data,32),b'\0'*32)
        self.assertEqual(bytes(output),b'\0'*C.sizeof(output));self.assertEqual(len(freed),1)
    def test_noninteractive_key_access_never_calls_dpapi(self):
        with patch.object(keys.sys.stdin,'isatty',return_value=False),patch.object(C,'WinDLL') as native:
            with self.assertRaises(PermissionError):keys.transform(b'S'*32,b'context')
        native.assert_not_called()
    def test_wrong_os_owner_never_accesses_protected_key(self):
        with patch('deployment.teacher_candidate.windows_integrity.WindowsIntegrity') as guard:
            guard.return_value.identity.return_value={'sid':'S-different'}
            with self.assertRaises(PermissionError):keys.seal(b'S'*32,'S-owner',Path('C:/private/test'),'a'*64)
    def test_unprotect_error_has_no_plaintext_fallback(self):
        with patch.object(keys,'_context',return_value=b'context'),patch.object(keys,'transform',side_effect=PermissionError('UNIT_NATIVE_FAILURE')):
            with self.assertRaises(PermissionError):keys.unseal(b'opaque','S-owner',Path('C:/private/test'),'a'*64)
