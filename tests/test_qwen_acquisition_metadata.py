"""Offline acquisition metadata fixtures only; no HTTP or model invocation."""
import copy,hashlib,importlib.util,json,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];BASE=ROOT/'artifacts/kali-qwen3b-acquisition-20261108'
_script = BASE/'inspect_metadata.py'
if _script.is_file():
    spec=importlib.util.spec_from_file_location('acquisition_metadata',_script);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
else:
    module = None
def fixture():
 if module is None: return {}, {}
 release=dict(tag_name='v0.40.15',draft=False,prerelease=False,assets=[dict(name='ollama-linux-amd64.tar.zst',size=1400000000,digest='sha256:'+module.RUNTIME_SHA,browser_download_url='https://github.com/ollama/ollama/releases/download/v0.40.15/ollama-linux-amd64.tar.zst')])
 kinds=['model','template','system','license'];layers=[dict(mediaType='application/vnd.ollama.image.'+kind,size=1000,digest='sha256:'+hashlib.sha256(kind.encode()).hexdigest()) for kind in kinds]
 model=dict(schemaVersion=2,mediaType='application/vnd.docker.distribution.manifest.v2+json',config=dict(mediaType='application/vnd.docker.container.image.v1+json',size=100,digest='sha256:'+hashlib.sha256(b'config').hexdigest()),layers=layers)
 return release,model
class MetadataTests(unittest.TestCase):
 def setUp(self):
  if module is None:
   raise unittest.SkipTest('Historical acquisition script excluded from checkout: inspect_metadata.py')
 def parse(self,r,m):return module.inspect(json.dumps(r).encode(),json.dumps(m).encode())
 def test_complete_fixture_not_clearance(self):
  r,m=fixture();out=self.parse(r,m);self.assertFalse(out['payloads_verified']);self.assertFalse(out['native_qualified']);self.assertEqual(len(out['layers']),4);self.assertIn('LOCALLY_COMPUTED',out['manifest_digest_provenance'])
 def test_missing_full_hash(self):
  r,m=fixture();m['layers'][0]['digest']='sha256:5ee4f07cdb9b'
  with self.assertRaises(ValueError):self.parse(r,m)
 def test_negative_and_bool_sizes(self):
  for size in (-1,True,4*1024**3):
   r,m=fixture();m['layers'][0]['size']=size
   with self.assertRaises(ValueError):self.parse(r,m)
 def test_release_mismatch(self):
  r,m=fixture();r['tag_name']='latest'
  with self.assertRaises(ValueError):self.parse(r,m)
 def test_runtime_digest_mismatch(self):
  r,m=fixture();r['assets'][0]['digest']='sha256:'+'0'*64
  with self.assertRaises(ValueError):self.parse(r,m)
 def test_ambiguous_runtime(self):
  r,m=fixture();r['assets']*=2
  with self.assertRaises(ValueError):self.parse(r,m)
 def test_untrusted_download_url(self):
  r,m=fixture();r['assets'][0]['browser_download_url']='https://example.com/payload'
  with self.assertRaises(ValueError):self.parse(r,m)
 def test_missing_license(self):
  r,m=fixture();m['layers'].pop()
  with self.assertRaises(ValueError):self.parse(r,m)
 def test_duplicate_descriptor(self):
  r,m=fixture();m['layers'].append(m['layers'][0])
  with self.assertRaises(ValueError):self.parse(r,m)
 def test_unknown_layer(self):
  r,m=fixture();m['layers'][0]['mediaType']='executable'
  with self.assertRaises(ValueError):self.parse(r,m)
 def test_duplicate_json_keys(self):
  with self.assertRaises(ValueError):module.load(b'{"x":1,"x":2}')
 def test_truncated_empty_oversized_json(self):
  for raw in (b'',b'{',b'x'*2097153):
   with self.assertRaises(ValueError):module.load(raw)
 def test_manifest_truthfully_incomplete(self):
  plan=json.loads((BASE/'ACQUISITION_MANIFEST.json').read_text());self.assertIsNone(plan['model']['manifest_sha256']);self.assertFalse(plan['runtime']['archive_inspected']);self.assertFalse(plan['installation_authorized'])
if __name__=='__main__':unittest.main()
