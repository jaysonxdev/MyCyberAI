"""Standards-shaped binary AXML: 16-byte node header, relative attribute offset, 20-byte attributes."""
import struct,unittest
from mycyberai.android_academy.parser import parse_manifest_bytes

def binary_manifest(value_type=3,value=2):
 strings=['manifest','package' if value_type==3 else 'versionCode','qa.binary'];offsets=[];data=b''
 for text in strings:
  offsets.append(len(data));data+=struct.pack('<H',len(text))+text.encode('utf-16le')+b'\x00\x00'
 data+=b'\x00'*((-len(data))%4)
 start=28+4*len(strings);pool=struct.pack('<HHIIIIII',1,28,start+len(data),len(strings),0,0,start,0)+b''.join(struct.pack('<I',x) for x in offsets)+data
 attr=struct.pack('<IIIHBBI',0xffffffff,1,2 if value_type==3 else 0xffffffff,8,0,value_type,value)
 node=struct.pack('<HHIIIIIHHHHHH',0x102,16,36+len(attr),1,0xffffffff,0xffffffff,0,20,20,1,0,0,0)+attr
 end=struct.pack('<HHIIIII',0x103,16,24,1,0xffffffff,0xffffffff,0)
 return struct.pack('<HHI',3,8,8+len(pool)+len(node)+len(end))+pool+node+end

class AndroidBinaryFormatContracts(unittest.TestCase):
 def test_real_layout_string_attribute(self):
  result=parse_manifest_bytes(binary_manifest());self.assertEqual(result.package_name,'qa.binary')
 def test_real_layout_typed_attribute(self):
  result=parse_manifest_bytes(binary_manifest(0x10,123));self.assertEqual(result.version_code,123)
