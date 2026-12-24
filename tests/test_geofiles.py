"""Exercise the real GeoFiles plan, retry, validation and publish paths offline."""
import json
from pathlib import Path
import sqlite3
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch
import zlib

from runtime import geofiles as geo


def body(name):
    if name.endswith('.srs'):
        return b'SRS\x01' + zlib.compress(b'valid rule-set data')
    if name.endswith('.dat'):
        return b'\x0a\x04\x0a\x02CN' * 1000
    return b'0' * 8192 + b'\xab\xcd\xefMaxMind.com' + b'1' * 50


class GeoTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = self.root / 'guiConfigs'
        self.cfg.mkdir()
        self.config = self.cfg / 'guiNConfig.json'
        self.config.write_text('{"ConstItem":{}}')
        self.rules = self.root / 'bin' / 'srss'
        self.rules.mkdir(parents=True)
        with sqlite3.connect(self.cfg / 'guiNDB.db') as db:
            db.execute('create table RoutingItem(RuleSet)')
            db.execute('insert into RoutingItem values(?)', (json.dumps([{
                'Ip':['geoip:cn','geoip:private','1.2.3.4'],
                'Domain':['geosite:gfw','geosite:google','example.org']
            }]),))
            db.execute('create table DNSItem(CoreType,NormalDNS,TunDNS)')
            db.execute('insert into DNSItem values(24,?,?)', ('{}',json.dumps({
                'rules':[{'rules':[{'rule_set':['geosite-greatfire','geoip-cn']}]}]
            })))
        db.close()

    def test_plan_matches_native_rules_including_nested_dns_and_defaults(self):
        files = geo.plan(self.root)
        self.assertEqual(len(files),13)
        self.assertIn('geosite-greatfire.srs',files)
        self.assertIn('geosite-geolocation-cn.srs',files)
        self.assertIn('geoip-private.srs',files)
        self.assertTrue(all(url.startswith('https://') for url in files.values()))
        self.assertFalse(any('example.org' in url for url in files.values()))

    def test_custom_sources_or_path_like_rules_never_reach_the_downloader(self):
        with sqlite3.connect(self.cfg / 'guiNDB.db') as db:
            db.execute('insert into RoutingItem values(?)',(json.dumps([{'Domain':['geosite:../secret']}]),))
        db.close()
        with self.assertRaises(geo.GeoError):
            geo.plan(self.root)
        self.config.write_text('{"ConstItem":{"SrsSourceUrl":"https://private.invalid/"}}')
        with self.assertRaisesRegex(geo.GeoError,'custom'):
            geo.plan(self.root)

    def test_transient_error_retries_only_one_file_then_all_files_are_current(self):
        attempts = []
        def get(url):
            name = url.split('/')[-1]
            attempts.append(name)
            if name=='geosite-greatfire.srs' and attempts.count(name)==1:
                raise ssl.SSLEOFError('EOF')
            return body(name)
        events = []
        with patch.object(geo.time,'sleep'):
            self.assertEqual(geo.refresh(self.root,get,events.append), (13,13))
        self.assertEqual(len(attempts),14)
        self.assertEqual(attempts.count('geosite-greatfire.srs'),2)
        self.assertEqual(attempts[-1],'geosite-greatfire.srs')
        self.assertEqual(geo.refresh(self.root,get,events.append), (13,0))
        self.assertTrue(any(event.get('retry') for event in events))
        self.assertEqual((self.rules/'geosite-google.srs').read_bytes(),body('google.srs'))

    def test_invalid_partial_or_changed_input_preserves_original_files(self):
        original = self.rules/'geosite-greatfire.srs'
        original.write_bytes(b'known-good')
        def get(url):
            return b'<html>bad</html>' if url.endswith('geoip.dat') else body(url)
        with self.assertRaisesRegex(geo.GeoError,'invalid'):
            geo.refresh(self.root,get,lambda _:None)
        self.assertEqual(original.read_bytes(),b'known-good')
        self.assertEqual(list(self.rules.iterdir()),[original])
        def changed(url):
            original.write_bytes(b'new native update')
            return body(url)
        with self.assertRaisesRegex(geo.GeoError,'conflict'):
            geo.refresh(self.root,changed,lambda _:None)
        self.assertEqual(original.read_bytes(),b'new native update')

    def test_mid_publish_failure_rolls_back_replaced_and_new_files(self):
        files = geo.plan(self.root)
        name = next(iter(files))
        old = geo.destination(self.root,name)
        old.write_bytes(b'old')
        replace = geo.os.replace
        calls = []
        def fail(source,target):
            calls.append(target)
            if len(calls)==4:
                raise OSError('full')
            replace(source,target)
        with patch.object(geo.os,'replace',side_effect=fail), self.assertRaises(OSError):
            geo.refresh(self.root,body,lambda _:None)
        self.assertEqual(old.read_bytes(),b'old')
        self.assertEqual([p for p in self.root.joinpath('bin').rglob('*') if p.is_file()],[old])

    def test_prepared_rules_only_apply_inside_the_later_desktop_switch(self):
        stage=self.root/'scratch';stage.mkdir()
        expected=geo.plan(self.root)
        total,count=geo.refresh(self.root,body,lambda _:None,prepare=stage)
        self.assertEqual((total,count),(len(expected),len(expected)))
        self.assertFalse(any(geo.destination(self.root,n).exists() for n in expected))
        geo.publish_prepared(self.root,stage,count)
        for n in expected:
            self.assertEqual(geo.destination(self.root,n).read_bytes(),body(n))
        self.assertEqual(geo.refresh(self.root,body,lambda _:None),(total,0))

    def test_prepared_batch_rechecks_native_changes_and_invalid_data_before_publication(self):
        stage=self.root/'scratch';stage.mkdir()
        _,count=geo.refresh(self.root,body,lambda _:None,prepare=stage)
        existing=geo.destination(self.root,'geosite.dat')
        existing.write_bytes(b'left-side-update')
        with self.assertRaisesRegex(geo.GeoError,'conflict'):
            geo.publish_prepared(self.root,stage,count)
        self.assertEqual(existing.read_bytes(),b'left-side-update')
        existing.unlink()
        (stage/'geosite.dat').write_bytes(b'truncated')
        with self.assertRaisesRegex(geo.GeoError,'invalid'):
            geo.publish_prepared(self.root,stage,count)
        self.assertFalse(any(f.is_file() for f in (self.root/'bin').rglob('*')))
        manifest=stage/'ready.json'
        data=json.loads(manifest.read_text(encoding='utf-8'))
        data['changed'][0]='../escape'
        manifest.write_text(json.dumps(data),encoding='utf-8')
        with self.assertRaisesRegex(geo.GeoError,'conflict'):
            geo.publish_prepared(self.root,stage,count)

    def test_redirect_allowlist_and_tls_tunnel_do_not_allow_direct_or_custom_hosts(self):
        for url in ('http://github.com/x','https://github.com.evil.invalid/x',
                    'https://127.0.0.1/x','https://github.com:444/x','https://user@github.com/x'):
            with self.subTest(url=url),self.assertRaises(geo.GeoError):
                geo.Downloader(10808).get(url)
        connection = Mock()
        response = connection.getresponse.return_value
        response.status=200
        response.getheader.return_value=None
        response.read.return_value=b'official bytes'
        with patch.object(geo.http.client,'HTTPSConnection',return_value=connection) as factory:
            downloader=geo.Downloader(10808)
            for name in ['one','two']:
                downloader.get('https://raw.githubusercontent.com/2dust/'+name)
            self.assertEqual(factory.call_count,1)
            self.assertEqual(factory.call_args.args[:2],('127.0.0.1',10808))
            connection.set_tunnel.assert_called_once_with('raw.githubusercontent.com',443)
            downloader.close()

    def test_rejects_truncated_data(self):
        for name in ('geoip.dat','geosite-google.srs','Country.mmdb','geoip.metadb'):
            with self.subTest(name=name):
                self.assertTrue(geo.valid(name,body(name)))
                self.assertFalse(geo.valid(name,body(name)[:-101] if not name.endswith('.srs') else body(name)[:-2]))
                self.assertFalse(geo.valid(name,b'<!DOCTYPE html>'+b' '*8000))

    def test_progress_uses_only_bounded_counts_and_valid_file_names(self):
        progress = dict(file='geosite-google.srs',done=18,total=20,retry=1)
        self.assertIn('18/20',geo.progress_text(progress))
        for change in (dict(done=-1), dict(total=1024), dict(retry=7),dict(file='../../x'),
                       dict(file='https://invalid.test/?token=hidden'),dict(done=True)):
            with self.assertRaises(geo.GeoError):
                geo.progress_text({**progress,**change})
        self.assertNotIn('hidden',geo.error_text(geo.GeoError('hidden','not-a-file/hidden')))
