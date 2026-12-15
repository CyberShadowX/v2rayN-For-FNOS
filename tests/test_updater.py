import hashlib
import io
import os
import ssl
import urllib.request
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from runtime import updater


class DownloadIntegrityTests(unittest.TestCase):
    def asset(self,body):
        return {'size':len(body),'sha256':hashlib.sha256(body).hexdigest(),'browser_download_url':'https://github.com/2dust/v2rayN/releases/download/test/file.zip'}

    def test_exact_bytes_and_hash_required(self):
        good=b'verified release bytes'
        for received in (b'wrong release bytes!',good[:-1],good+b'x'):
            with self.subTest(received=received),tempfile.TemporaryDirectory() as tmp:
                with patch.object(updater,'open_url',return_value=io.BytesIO(received)):
                    with self.assertRaises(ValueError):updater.download(self.asset(good),Path(tmp)/'asset')

    @patch('runtime.updater.time.sleep')
    def test_transient_tls_or_short_read_retries_through_the_same_proxy(self, _):
        body=b'complete contents'
        with tempfile.TemporaryDirectory() as tmp, patch.object(updater,'open_url',side_effect=[
                ssl.SSLEOFError('TLS EOF'),io.BytesIO(body[:5]),io.BytesIO(body)]) as request:
            path=Path(tmp)/'asset'
            updater.download(self.asset(body), path, 10808)
            self.assertEqual([c.args[1] for c in request.call_args_list],[10808,10808,10808])
            self.assertEqual(path.read_bytes(),body)

    def test_hash_mismatch_does_not_retry_or_leave_an_unverified_asset(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(updater,'open_url',return_value=io.BytesIO(b'bad')) as request:
            path=Path(tmp)/'asset'
            with self.assertRaises(ValueError):updater.download(self.asset(b'abc'),path,10808)
            self.assertEqual(request.call_count,1)
            self.assertFalse(path.exists())

    def test_retry_does_not_delete_preexisting_data(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(updater,'open_url',return_value=io.BytesIO(b'xyz')):
            path=Path(tmp)/'asset'
            path.write_bytes(b'keep')
            with self.assertRaises(FileExistsError):updater.download(self.asset(b'xyz'),path)
            self.assertEqual(path.read_bytes(),b'keep')

    def test_verified_download(self):
        body=b'official release'
        with tempfile.TemporaryDirectory() as tmp,patch.object(updater,'open_url',return_value=io.BytesIO(body)):
            path=Path(tmp)/'asset';updater.download(self.asset(body),path)
            self.assertEqual(path.read_bytes(),body)

    def test_asset_url_cannot_be_arbitrary_host(self):
        for url in ('http://github.com/file','https://github.com.evil/file','file:///etc/passwd','https://api.github.com.evil/repos/x'):
            with self.subTest(url=url),self.assertRaises(ValueError):updater.open_url(url)

    def test_local_proxy_is_used_even_for_redirects_with_no_proxy_star(self):
        calls=[]
        def observe(handler,req):
            calls.append((req.host,req._tunnel_host))
            if len(calls)==1:
                return handler.parent.error('https',req,io.BytesIO(),302,'redirect',
                                     {'location':'https://release-assets.githubusercontent.com/path'})
            response=io.BytesIO(b'{}')
            response.code=200
            response.msg='OK'
            response.info=lambda:{}
            return response
        with patch.dict(os.environ,{'NO_PROXY':'*','no_proxy':'*'}), \
             patch.object(urllib.request.HTTPSHandler,'https_open',observe):
            updater.open_url('https://github.com/example/file',10808)
            updater.open_url('https://api.github.com/repos/a/b',10808)
        self.assertEqual(calls,[('127.0.0.1:10808',host) for host in (
            'github.com','release-assets.githubusercontent.com','api.github.com')])

    def test_failed_staging_is_removed(self):
        class Adapter:
            def extract(self,*args):raise ValueError('bad archive')
        asset={'version':'1.0.0','name':'a.zip','size':1,'sha256':'0'*64}
        with tempfile.TemporaryDirectory() as tmp,patch.object(updater,'latest',return_value=asset),patch.object(updater,'download'):
            with self.assertRaises(ValueError):updater.stage(Adapter(),Path(tmp))
            self.assertEqual(list(Path(tmp).iterdir()),[])


if __name__=='__main__':unittest.main()
