import copy
import unittest
from mycyberai.tutor.direct_vm_binding_model import validate_snapshot

class DirectModel(unittest.TestCase):
    def setUp(self):
        self.e=dict(pid=7,start_filetime=42,image='C:\\vmware-vmx.exe',vmx='C:\\approved.vmx',vmx_sha256='a'*64,image_sha256='b'*64)
        self.b={k:self.e[k] for k in ('pid','start_filetime','image')};self.b['alive']=True
        self.rows=[dict(pid=7,command_line='approved typed string',vmx_sha256='a'*64,image_sha256='b'*64)]
        self.args=[self.e['image'],self.e['vmx']]
    def call(self,**kw):
        d=dict(expected=self.e,before=self.b,rows=self.rows,after=copy.deepcopy(self.b),argv=self.args,query_complete=True,resources_released=True,deadline_met=True);d.update(kw);return validate_snapshot(**d)
    def test_valid(self):self.assertFalse(self.call()['native_authorization'])
    def test_incomplete_timeout_and_cleanup(self):
        for key in ('query_complete','resources_released','deadline_met'):
            with self.subTest(key=key),self.assertRaises(PermissionError):self.call(**{key:False})
    def test_missing_ambiguous_and_identity_changed(self):
        for patch in ({'rows':[]},{'rows':self.rows*2},{'after':{**self.b,'start_filetime':43}},{'after':{**self.b,'alive':False}},{'argv':self.args+[self.e['vmx']]}):
            with self.subTest(patch=patch),self.assertRaises(PermissionError):self.call(**patch)
    def test_null_empty_and_wrong_row(self):
        for command in (None,'','\x00','x'*32769,7):
            with self.subTest(command=type(command)),self.assertRaises(PermissionError):self.call(rows=[{**self.rows[0],'command_line':command}])
        with self.assertRaises(PermissionError):self.call(rows=[{**self.rows[0],'pid':8}])
