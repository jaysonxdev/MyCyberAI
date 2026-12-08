import asyncio
import io
import os
import unittest
from unittest.mock import patch
import httpx
from mycyberai.config import Settings
from mycyberai.vision import Vision, VisionFailure, normalize_image, decoder_available

class VisionInference(unittest.TestCase):
    def run_fixture(self, handler):
        original=httpx.AsyncClient
        with patch('mycyberai.vision.httpx.AsyncClient',side_effect=lambda **kw:original(**kw,transport=httpx.MockTransport(handler))):
            return asyncio.run(Vision(Settings(vision_model='fixture-vision')).describe([b'fixture']))

    def test_model_missing_no_text_unload_or_handoff(self):
        calls=[]
        def handler(r):calls.append(r.url.path);return httpx.Response(404,json={'error':'model absent SECRET'})
        with self.assertRaises(VisionFailure) as error:self.run_fixture(handler)
        self.assertEqual(error.exception.code,'vision_model_missing');self.assertNotIn('SECRET',str(error.exception))
        self.assertEqual(calls,['/api/show'])

    def test_sequential_unload_inference_and_description(self):
        calls=[]
        def handler(r):
            import json
            body=json.loads(r.content);calls.append(r.url.path)
            if r.url.path=='/api/show':return httpx.Response(200,json={'capabilities':['vision']})
            if r.url.path=='/api/generate':
                self.assertEqual(body['keep_alive'],0);self.assertNotIn('prompt',body);return httpx.Response(200,json={'done':True})
            self.assertEqual(body['keep_alive'],0);return httpx.Response(200,json={'done':True,'message':{'content':'A blue square, uncertain details.'}})
        self.assertIn('blue square',self.run_fixture(handler));self.assertEqual(calls,['/api/show','/api/generate','/api/chat'])

    def test_oom_and_timeout_specific_sanitized_errors(self):
        for timeout in (False,True):
            def handler(r):
                if r.url.path=='/api/show':return httpx.Response(200,json={'capabilities':['vision']})
                if r.url.path=='/api/generate':return httpx.Response(200,json={'done':True})
                if timeout:raise httpx.ReadTimeout('SECRET',request=r)
                return httpx.Response(500,json={'error':'CUDA out of memory SECRET'})
            with self.assertRaises(VisionFailure) as error:self.run_fixture(handler)
            self.assertEqual(error.exception.code,'vision_timeout' if timeout else 'vision_memory');self.assertNotIn('SECRET',str(error.exception))

    @unittest.skipUnless(os.getenv('MYCYBERAI_TEST_LOCAL_VISION')=='1','Explicit local vision smoke opt-in required')
    def test_real_local_generated_image(self):
        if not decoder_available():self.skipTest('Pillow unavailable')
        vision=Vision(Settings())
        status=asyncio.run(vision.status())
        if not status['available']:self.skipTest('Configured local vision model unavailable: '+status['diagnostic'])
        from PIL import Image
        buf=io.BytesIO();Image.new('RGB',(64,64),'blue').save(buf,format='PNG')
        data,_,_=normalize_image(buf.getvalue());description=asyncio.run(vision.describe([data]))
        self.assertTrue(description.strip()) # Human checks actual visual grounding.
