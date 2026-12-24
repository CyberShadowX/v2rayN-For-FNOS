"""One-click desktop core compatibility, safety and component selection."""
import gzip
import io
from pathlib import Path
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

from runtime import client_cores as cores, updater
from test_mihomo_adapter import elf


def release(adapter, version='1.19.35'):
    name = adapter.template.format(version=version)
    return {'tag_name': 'v' + version, 'draft': False, 'prerelease': False,
            'assets': [{'name': name, 'size': 1234, 'digest': 'sha256:' + 'a' * 64,
                        'browser_download_url': f'https://github.com/{adapter.REPOSITORY}/releases/download/v{version}/{name}'}]}


class CoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bin = self.root/'bin'
        self.bin.mkdir()
        self.stage = self.root/'stage'
        self.stage.mkdir()

    def test_native_linux_downloads_and_separate_mihomo_variants(self):
        desktop = release(cores.MIHOMO)
        helper = release(cores.MIHOMO)['assets'][0]
        for key in ('name','browser_download_url'):
            helper[key] = helper[key].replace('amd64-v1-', 'amd64-compatible-')
        desktop['assets'].append(helper)
        client, nas = cores.MihomoReleases.release_asset(desktop)
        self.assertEqual(client['name'], 'mihomo-linux-amd64-v1-v1.19.35.gz')
        self.assertEqual(nas['name'], 'mihomo-linux-amd64-compatible-v1.19.35.gz')
        self.assertEqual(cores.XRAY.release_asset(release(cores.XRAY))['name'], 'Xray-linux-64.zip')
        self.assertEqual(cores.SING_BOX.release_asset(release(cores.SING_BOX))['name'],
                         'sing-box-1.19.35-linux-amd64.tar.gz')

    def test_release_rejects_previews_duplicate_files_invalid_origin_size_or_digest(self):
        for adapter in (cores.XRAY, cores.SING_BOX, cores.MIHOMO):
            for key,value in [('tag_name','v2.3.4-beta'),('draft',True),('prerelease',True),
                              ('tag_name','v1.2.3/../fake'),('tag_name','v1.2.3.4')]:
                with self.assertRaises(ValueError):
                    adapter.release_asset({**release(adapter),key:value})
            for key,value in [('size',True),('size',-1),('size',1024**3),('digest','sha256:bad'),
                              ('browser_download_url','https://example.invalid/file')]:
                bad=release(adapter)
                bad['assets'][0][key]=value
                with self.assertRaises(ValueError):
                    adapter.release_asset(bad)
            bad=release(adapter)
            bad['assets'] *= 2
            with self.assertRaises(ValueError):
                adapter.release_asset(bad)

    def test_shared_metadata_request_and_numeric_comparison(self):
        calls=[]
        def latest(source,port,cancel):
            calls.append((source.REPOSITORY,port))
            if source is cores.MihomoReleases:
                return {'version':'1.19.35'}, {'version':'1.19.35'}
            return {'version':'26.11.10' if source is cores.XRAY else '1.14.10'}
        with patch.object(updater,'latest',side_effect=latest):
            assets=cores.catalog(10808,threading.Event(),lambda _:None)
        self.assertEqual(len(set(calls)),4)
        self.assertEqual(calls.count(('MetaCubeX/mihomo',10808)),1)
        versions=cores.compare({'xray':'26.11.9','sing_box':'1.14.11','mihomo':'1.19.35'},assets)
        self.assertTrue(versions['xray']['available'])
        self.assertFalse(versions['sing_box']['available'])
        self.assertFalse(versions['mihomo']['available'])

    def test_newer_installed_release_is_never_downgraded_by_the_combined_plan(self):
        with patch.object(updater,'download') as download:
            staged=updater.stage(None,self.root,current={'version':'8.0.0'},
                                 current_core={'version':'1.20.0'},
                                 assets=({'version':'7.25.6'},{'version':'1.19.35'}))
        self.assertIsNone(staged)
        download.assert_not_called()

    def test_extracts_exact_linux_files_without_rules_or_untrusted_paths(self):
        archive=self.root/'file.zip'
        with zipfile.ZipFile(archive,'w') as z:
            z.writestr('geoip.dat',b'not an engine')
            z.writestr('../escape',b'not an engine')
            z.writestr('xray',elf())
        cores.extract('xray',{},archive,self.stage/'xray')
        self.assertEqual(list((self.stage/'xray').iterdir()),[self.stage/'xray/xray'])
        self.assertFalse((self.root/'escape').exists())
        archive.write_bytes(gzip.compress(elf()))
        cores.extract('mihomo',{},archive,self.stage/'mihomo')
        self.assertEqual((self.stage/'mihomo/mihomo').read_bytes(),elf())
        with zipfile.ZipFile(archive,'w') as z:z.writestr('xray',b'<html>bad</html>')
        with self.assertRaises(ValueError):cores.extract('xray',{},archive,self.stage/'bad')

    def test_sing_box_needs_its_own_complete_library_pair_and_rejects_links(self):
        for case in ('ok','missing','symlink','wrong-version'):
            archive=self.root/'sing.tar.gz'
            with tarfile.open(archive,'w:gz') as t:
                for name in ('sing-box','libcronet.so'):
                    if case=='missing' and name=='libcronet.so':continue
                    version='1.2.4' if case=='wrong-version' else '1.2.3'
                    info=tarfile.TarInfo(f'sing-box-{version}-linux-amd64/{name}')
                    if case=='symlink' and name=='libcronet.so':
                        info.type=tarfile.SYMTYPE;info.linkname='../outside'
                        t.addfile(info)
                    else:
                        body=elf(kind=3)
                        info.size=len(body)
                        t.addfile(info,io.BytesIO(body))
            dest=self.stage/case
            if case=='ok':
                cores.extract('sing_box',{'version':'1.2.3'},archive,dest)
                self.assertEqual({p.name for p in dest.iterdir()},{'sing-box','libcronet.so'})
            else:
                with self.assertRaises(ValueError):
                    cores.extract('sing_box',{'version':'1.2.3'},archive,dest)

    def test_only_changed_desktop_core_download_uses_the_configured_proxy(self):
        assets={k:{'version':'2.0.0','name':k+'.gz'} for k in cores.PROGRAMS}
        plan=cores.compare({'xray':'2.0.0','mihomo':'1.0.0','sing_box':'3.1.0'},assets)
        def get(asset,archive,port,cancel,progress):
            self.assertEqual(port,10808)
            archive.write_bytes(gzip.compress(elf()))
        with patch.object(updater,'download',side_effect=get) as download:
            cores.stage(self.stage,assets,plan,10808,threading.Event(),lambda _:None)
        download.assert_called_once()
        self.assertEqual(list(self.stage.iterdir()),[self.stage/'mihomo'])

    def test_program_banners_are_tightly_parsed_without_forwarding_raw_data(self):
        for key,name in cores.PROGRAMS.items():
            (self.bin/key).mkdir()
            (self.bin/key/name).write_bytes(b'fixture')
        def run(args,*,stdout,**kwargs):
            banner={'xray':'Xray 26.12.22 (Xray, Penetrates Everything.)',
                    'mihomo':'Mihomo Meta v1.19.35 linux amd64',
                    'sing-box':'sing-box version 1.14.11'}
            stdout.write((banner[Path(args[0]).name]+'\nprivate-marker').encode())
        with patch.object(cores.os,'geteuid',return_value=123,create=True), \
                patch.object(cores.subprocess,'run',side_effect=run):
            self.assertEqual(cores.probe(self.bin),{'xray':'26.12.22','mihomo':'1.19.35','sing_box':'1.14.11'})
        with patch.object(cores.os,'geteuid',return_value=0,create=True), \
                patch.object(cores.subprocess,'run') as run_cmd:
            with self.assertRaises(PermissionError):cores.probe(self.bin)
            run_cmd.assert_not_called()
        with self.assertRaises(ValueError):
            cores.validated_versions({'xray':'1.1.1\nsecret','mihomo':'1.2.3','sing_box':''})

    def test_preferred_custom_executables_are_not_shadowed_or_replaced(self):
        for key,names in cores.PREFERRED_NAMES.items():
            (self.bin/key).mkdir()
            for name in names:
                with self.subTest(name=name), patch.object(cores.os,'geteuid',return_value=3,create=True):
                    alias=self.bin/key/name
                    alias.write_bytes(b'custom')
                    with self.assertRaises(cores.CustomCore):
                        cores.probe(self.bin)
                    self.assertEqual(alias.read_bytes(),b'custom')
                    alias.unlink()

    def test_gui_overlay_preserves_newer_desktop_engines_and_custom_rules(self):
        bundle=self.root/'new-gui-bin'
        bundle.mkdir()
        for key,name in cores.PROGRAMS.items():
            for parent in (bundle,self.bin,self.stage):
                (parent/key).mkdir()
                (parent/key/name).write_bytes(parent.name.encode())
        (self.bin/'geoip.dat').write_bytes(b'custom')
        (bundle/'geoip.dat').write_bytes(b'archive')
        (bundle/'resource').write_bytes(b'new')
        old={'xray':'1.0.0','sing_box':'2.0.0','mihomo':'2.0.0'}
        plan=cores.compare(old,{k:{'version':'2.0.0'} for k in old})
        with patch.object(cores.os,'geteuid',return_value=123,create=True), \
                patch.object(cores,'probe',side_effect=[old,{**old,'xray':'2.0.0'}]):
            cores.apply(self.root,self.stage,plan,0,bundle)
        self.assertEqual((self.bin/'xray/xray').read_bytes(),b'stage')
        self.assertEqual((self.bin/'sing_box/sing-box').read_bytes(),b'bin')
        self.assertEqual((self.bin/'mihomo/mihomo').read_bytes(),b'bin')
        self.assertEqual((self.bin/'geoip.dat').read_bytes(),b'custom')
        self.assertEqual((self.bin/'resource').read_bytes(),b'new')
        with patch.object(cores.os,'geteuid',return_value=123,create=True), \
                patch.object(cores,'probe',return_value={**old,'xray':'5.0.0'}):
            with self.assertRaisesRegex(ValueError,'changed during download'):
                cores.apply(self.root,self.stage,plan,0,bundle)
