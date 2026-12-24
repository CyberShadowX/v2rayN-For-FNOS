"""Stable v2rayN desktop cores. The privileged side only handles verified releases.

Only the desktop account may inspect executable versions or write the profile.
The two Mihomo binaries have different lifetimes and never share writable files.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters import mihomo, v2rayn
from runtime import geofiles, updater

LABELS = {'xray': 'Xray', 'mihomo': '客户端 Mihomo', 'sing_box': 'sing-box'}
PROGRAMS = {'xray': 'xray', 'mihomo': 'mihomo', 'sing_box': 'sing-box'}
# The Linux desktop prefers these names over the files shipped by fnOS.
# Updating a shadowed file would report success while leaving the active engine unchanged.
PREFERRED_NAMES = {
    'sing_box': ('sing-box-client',),
    'mihomo': ('mihomo-linux-amd64-v1', 'mihomo-linux-amd64', 'mihomo-linux-arm64',
               'mihomo-linux-riscv64', 'mihomo-linux-loong64-abi2', 'clash'),
}
CUSTOM_EXIT = 65


class CustomCore(ValueError):
    def __init__(self):
        super().__init__('检测到优先加载的自定义内核，请在原版窗口更新')


VERSION = r'(?:0|[1-9][0-9]{0,7})(?:\.(?:0|[1-9][0-9]{0,7})){2}'
BANNERS = {
    'xray': r'Xray v?',
    'mihomo': r'Mihomo (?:Meta )?v?',
    'sing_box': r'sing-box version v?',
}
LIBRARY = 'libcronet.so'


class Release:
    def __init__(self, repository, template):
        self.REPOSITORY = repository
        self.template = template

    def release_asset(self, release):
        if not isinstance(release, dict) or release.get('draft') or release.get('prerelease'):
            raise ValueError('Expected a stable release')
        tag = release.get('tag_name')
        if not isinstance(tag, str) or not re.fullmatch('v' + VERSION, tag):
            raise ValueError('Invalid release tag')
        name = self.template.format(version=tag[1:])
        assets = release.get('assets')
        if not isinstance(assets, list):
            raise ValueError('Missing assets')
        matches = [a for a in assets if isinstance(a, dict) and a.get('name') == name]
        if len(matches) != 1:
            raise ValueError('Expected one Linux amd64 archive')
        asset = matches[0]
        url = f'https://github.com/{self.REPOSITORY}/releases/download/{tag}/{name}'
        size, digest = asset.get('size'), asset.get('digest')
        if (asset.get('browser_download_url') != url or type(size) is not int
                or not 0 < size <= mihomo.MAX_ARCHIVE_SIZE or not isinstance(digest, str)
                or not re.fullmatch(r'sha256:[0-9a-fA-F]{64}', digest)):
            raise ValueError('Invalid official release asset')
        return dict(name=name, version=tag[1:], browser_download_url=url,
                    sha256=digest[7:].lower(), size=size)


XRAY = Release('XTLS/Xray-core', 'Xray-linux-64.zip')
SING_BOX = Release('SagerNet/sing-box', 'sing-box-{version}-linux-amd64.tar.gz')
MIHOMO = Release(mihomo.REPOSITORY, 'mihomo-linux-amd64-v1-v{version}.gz')


class MihomoReleases:
    """The native v2rayN updater uses amd64-v1. The NAS helper uses compatible."""
    REPOSITORY = mihomo.REPOSITORY

    @staticmethod
    def release_asset(release):
        return MIHOMO.release_asset(release), mihomo.release_asset(release)


def catalog(port, cancel, report):
    """One query per project, shared by the desktop and network Mihomo."""
    sources = {'client': v2rayn, 'mihomo': MihomoReleases, 'xray': XRAY, 'sing_box': SING_BOX}
    labels = {'client': '客户端', **LABELS, 'mihomo': 'Mihomo'}
    report('检查客户端、三个内核和网络组件')
    result = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {key: pool.submit(updater.latest, source, port, cancel=cancel)
                   for key, source in sources.items()}
        for key, pending in futures.items():
            report('检查' + labels[key] + '版本')
            result[key] = pending.result()
    result['mihomo'], result['network'] = result['mihomo']
    return result


def validated_versions(data):
    if (not isinstance(data, dict) or set(data) != set(PROGRAMS)
            or any(not isinstance(v, str) or (v and not re.fullmatch(VERSION, v))
                   for v in data.values())):
        raise ValueError('Invalid desktop core versions')
    return data


def compare(versions, assets):
    validated_versions(versions)
    return {key: {'current': versions[key], 'latest': assets[key]['version'],
                  'available': updater.newer(assets[key]['version'], versions[key])} for key in PROGRAMS}


def _write_elf(source, size, dest):
    """Only copy a fixed archive member, never extract a supplied filesystem path."""
    if not 64 <= size <= mihomo.MAX_UNPACKED_SIZE:
        raise ValueError('Unreasonable executable size')
    with dest.open('xb') as out:
        shutil.copyfileobj(source, out, 1024 * 1024)
    if dest.stat().st_size != size:
        raise ValueError('Truncated executable')
    mihomo.validate_amd64(dest)
    dest.chmod(0o755)


def extract(key, asset, archive, folder):
    if key == 'mihomo':
        mihomo.extract(archive, folder)
    elif key == 'xray':
        folder.mkdir()
        with zipfile.ZipFile(archive) as package:
            entries = [entry for entry in package.infolist() if entry.filename == 'xray']
            if len(entries) != 1 or stat.S_IFMT(entries[0].external_attr >> 16) not in (0, stat.S_IFREG):
                raise ValueError('Invalid Xray executable')
            with package.open(entries[0]) as source:
                _write_elf(source, entries[0].file_size, folder / 'xray')
    elif key == 'sing_box':
        folder.mkdir()
        prefix = f"sing-box-{asset['version']}-linux-amd64/"
        wanted = {'sing-box', LIBRARY}
        found = set()
        with tarfile.open(archive, mode='r|gz') as package:
            for index, member in enumerate(package):
                if index >= 64 or member.size > mihomo.MAX_UNPACKED_SIZE:
                    raise ValueError('Unexpected sing-box archive')
                if member.name not in {prefix + name for name in wanted}:
                    continue
                name = member.name[len(prefix):]
                if not member.isfile() or name in found:
                    raise ValueError('Invalid sing-box member')
                with package.extractfile(member) as source:
                    _write_elf(source, member.size, folder / name)
                found.add(name)
        if found != wanted:
            raise ValueError('Incomplete sing-box distribution')
    else:
        raise ValueError('Unknown desktop core')
    folder.chmod(0o755)
    (folder / PROGRAMS[key]).chmod(0o755)


def stage(folder, assets, versions, port, cancel, report):
    """Create only changed desktop cores in root-owned scratch space."""
    for key, row in versions.items():
        if not row['available']:
            continue
        if cancel.is_set():
            raise RuntimeError('Stopping')
        label, asset = LABELS[key], assets[key]
        target = folder / key
        report('下载 ' + label)
        archive = folder / asset['name']
        updater.download(asset, archive, port, cancel,
                         progress=lambda part: report(f'下载 {label} · {part}'))
        report('校验并解压 ' + label)
        extract(key, asset, archive, target)
        archive.unlink()


def _desktop_only():
    if getattr(os, 'geteuid', lambda: -1)() == 0:
        raise PermissionError('Requires the desktop account')


def _regular(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('Not a regular core file')
    return path.is_file()


def _guard(*folders):
    if any(p.is_symlink() or (p.exists() and not p.is_dir()) for p in folders):
        raise ValueError('Invalid desktop folder')


def probe(folder):
    _desktop_only()
    _guard(folder.parent, folder)
    versions = {}
    for key, name in PROGRAMS.items():
        directory = folder / key
        _guard(directory)
        if any((directory / alias).is_file() for alias in PREFERRED_NAMES.get(key, ())):
            raise CustomCore()
        binary = directory / name
        if not _regular(binary):
            versions[key] = ''
            continue
        # Never send the raw program banner, environment or stderr to the portal.
        with tempfile.TemporaryFile() as output:
            subprocess.run([str(binary), '-v' if key == 'mihomo' else 'version'],
                           stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                           cwd=directory, timeout=5, check=True)
            output.seek(0)
            line = output.readline(512).decode('utf-8', errors='replace').strip()
        match = re.match(BANNERS[key] + '(' + VERSION + r')(?=\s|$)', line, re.I)
        if not match:
            raise ValueError('Unrecognized desktop core banner')
        versions[key] = match.group(1)
    return versions


def _replace(source, target):
    _regular(target)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as output:
        temp = Path(output.name)
    try:
        shutil.copyfile(source, temp)
        temp.chmod(0o755)
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)


def apply(root, scratch, versions, geo_count, bundle_bin=None):
    """Called once, as the desktop account, after quiescing and taking a snapshot."""
    _desktop_only()
    binaries = root / 'bin'
    installed = probe(binaries)
    if installed != {k: row['current'] for k, row in versions.items()}:
        raise ValueError('Desktop core versions changed during download')
    if geo_count:
        geofiles.publish_prepared(root, scratch / 'geo', geo_count)
    if bundle_bin:
        # Keep existing rules and managed engines. New bundle resources are
        # seeded only where missing, never over the live versions or custom rules.
        for source in bundle_bin.rglob('*'):
            rel = source.relative_to(bundle_bin)
            if rel.parts[0] in PROGRAMS or source.is_dir():
                continue
            dest = binaries / rel
            _guard(*dest.parents)
            if not _regular(dest):
                dest.parent.mkdir(parents=True, exist_ok=True)
                _replace(source, dest)
    for key, row in versions.items():
        if not row['available']:
            continue
        folder = binaries / key
        _guard(folder)
        folder.mkdir(exist_ok=True)
        for name in ([LIBRARY, PROGRAMS[key]] if key == 'sing_box' else [PROGRAMS[key]]):
            _replace(scratch / key / name, folder / name)
    expected = {k: row['latest'] if row['available'] else row['current'] for k, row in versions.items()}
    if probe(binaries) != expected:
        raise ValueError('Installed core versions differ from the selected releases')


if __name__ == '__main__':
    _desktop_only()
    os.umask(0o077)
    if sys.argv[1] == 'versions':
        try:
            print(json.dumps(probe(Path(sys.argv[2]))))
        except CustomCore:
            raise SystemExit(CUSTOM_EXIT) from None
    elif sys.argv[1] == 'apply':
        data = json.load(sys.stdin)
        apply(Path(sys.argv[2]), Path(sys.argv[3]), data['versions'], data['geo_count'],
              Path(data['bundle']) if data['bundle'] else None)
    else:
        raise SystemExit(2)
