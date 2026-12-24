"""v2rayN GeoFiles worker. Run as the desktop account, never as root.

The default sources and routing/DNS selection follow v2rayN's UpdateService.
Only file identifiers are accepted from the profile. No user URLs, node data,
proxy credentials or signed GitHub redirect URLs are returned to the portal.
"""
from __future__ import annotations

import hashlib
from collections import deque
import http.client
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urljoin, urlsplit
import zlib

RAW = 'https://raw.githubusercontent.com/'
HOSTS = {'raw.githubusercontent.com', 'github.com', 'release-assets.githubusercontent.com',
         'objects.githubusercontent.com'}
FIXED = {
    'geoip-only-cn-private.dat': RAW + 'Loyalsoldier/geoip/release/geoip-only-cn-private.dat',
    'Country.mmdb': RAW + 'Loyalsoldier/geoip/release/Country.mmdb',
    'geoip.metadb': 'https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb',
    **{name: 'https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/' + name
       for name in ('geosite.dat', 'geoip.dat')}
}
LIMIT = 64 * 1024 * 1024
MAX_FILES = 128
SRS = re.compile(r'geo(?:ip|site)-[a-zA-Z0-9_@!+-][a-zA-Z0-9_@!+.-]{0,95}\.srs')


class GeoError(Exception):
    def __init__(self, code, name=''):
        super().__init__(code)
        self.code, self.name = code, name


def _safe_name(value):
    return isinstance(value,str) and (value in FIXED or (SRS.fullmatch(value) and '..' not in value))


def error_text(error):
    messages = {
        'custom':'已配置自定义规则源，请在原版窗口更新',
        'unsupported':'当前规则配置需要在原版窗口更新',
        'timeout':'下载超时，请检查代理节点后重试',
        'connection':'下载连接中断，请检查代理节点后重试',
        'certificate':'TLS 证书校验失败',
        'invalid':'文件格式或内容不完整，未替换规则',
        'http':'规则源未返回文件，请稍后重试',
        'limit':'规则数量或文件大小超过限制',
        'source':'下载来源校验失败',
        'conflict':'规则或配置正在变化，请结束原版更新后重试',
        'storage':'文件读写失败，请检查权限和空间',
        'restore':'规则恢复未完成，已保留恢复材料',
    }
    name = error.name + ' · ' if _safe_name(error.name) else ''
    return name + messages.get(error.code, '未能确认更新结果，请重新检查')


def progress_text(event):
    done, total, retry = (event.get(k) for k in ('done','total','retry'))
    if not (all(type(n) is int for n in (done,total,retry)) and 0 <= done < total <= MAX_FILES
            and 0 <= retry <= 3 and _safe_name(event.get('file'))):
        raise GeoError('worker')
    suffix = f' · 重试 {retry}/3' if retry else ''
    return f"GeoFiles {done}/{total} · {event['file']}{suffix}"


def run_worker(user, env, root, port, cancel, report, *, prepare=None):
    """Bound the unprivileged worker's lifetime and validate its output before relaying it."""
    args = ['runuser','-u',user,'--preserve-environment','--','python3','-IBu',
            str(Path(__file__).resolve()),str(root),str(port)]
    if prepare is not None:
        args.append(str(prepare))
    deadline = time.monotonic()+165
    with subprocess.Popen(args,env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL,start_new_session=True) as child:
        try:
            result = None
            pending = b''
            with selectors.DefaultSelector() as reader:
                reader.register(child.stdout,selectors.EVENT_READ)
                while True:
                    if cancel.is_set() or time.monotonic() > deadline:
                        raise GeoError('timeout')
                    if not reader.select(.4):
                        continue
                    chunk = os.read(child.stdout.fileno(),4096)
                    if not chunk:
                        break
                    pending += chunk
                    while b'\n' in pending:
                        line, pending = pending.split(b'\n',1)
                        event = json.loads(line)
                        if not isinstance(event,dict) or result is not None:
                            raise GeoError('worker')
                        if 'error' in event:
                            if not isinstance(event['error'],str):
                                raise GeoError('worker')
                            raise GeoError(event['error'],event.get('file',''))
                        if 'changed' in event:
                            count,changed=event.get('total'),event['changed']
                            if type(count) is not int or type(changed) is not int or not 0 <= changed <= count <= MAX_FILES or count < len(FIXED):
                                raise GeoError('worker')
                            result=(count,changed)
                        else:
                            report(progress_text(event))
                    if len(pending)>1024:
                        raise GeoError('worker')
            if child.wait(timeout=3) or pending or result is None:
                raise GeoError('worker')
            return result
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    child.kill()


def plan(root: Path) -> dict[str, str]:
    cfg = root / 'guiConfigs'
    settings = json.loads((cfg/'guiNConfig.json').read_text(encoding='utf-8-sig'))
    const = settings.get('ConstItem') or {}
    if const.get('GeoSourceUrl') or const.get('SrsSourceUrl'):
        raise GeoError('custom')
    rules = {'geosite-google','geosite-cn','geosite-geolocation-cn','geosite-category-ads-all'}

    def collect_dns(items):
        for item in items or []:
            tags = item.get('rule_set') or []
            for tag in [tags] if isinstance(tags,str) else tags:
                if tag.startswith(('geoip-','geosite-')):
                    rules.add(tag)
            collect_dns(item.get('rules'))

    db = sqlite3.connect((cfg/'guiNDB.db').resolve().as_uri()+'?mode=ro', uri=True, timeout=2)
    try:
        db.execute('pragma trusted_schema=OFF')
        for row, in db.execute('select RuleSet from RoutingItem'):
            for rule in json.loads(row or '[]') or []:
                for field, prefix in (('Ip','geoip:'),('Domain','geosite:')):
                    for tag in rule.get(field) or []:
                        if tag.startswith(prefix):
                            rules.add(tag.replace(':','-',1))
        for normal, tun in db.execute('select NormalDNS,TunDNS from DNSItem where CoreType=24'):
            for text in (normal,tun):
                if text and text.strip():
                    collect_dns(json.loads(text).get('rules'))
    finally:
        db.close()
    if len(rules) + len(FIXED) > MAX_FILES:
        raise GeoError('limit')
    files = {}
    for tag in sorted(rules):
        name = tag + '.srs'
        if not SRS.fullmatch(name) or '..' in name:
            raise GeoError('unsupported')
        kind = tag.split('-',1)[0]
        files[name] = RAW + f'2dust/sing-box-rules/rule-set-{kind}/{name}'
    return {**files, **FIXED}


class Downloader:
    """Reuse the verified TLS tunnel for small files, always via this client's mixed port."""
    def __init__(self, port):
        self.port = port
        self.connections = {}
        self.context = ssl.create_default_context()

    def close(self):
        for connection in self.connections.values():
            connection.close()
        self.connections.clear()

    def get(self, url):
        host = None
        try:
            for _ in range(5):
                parsed = urlsplit(url)
                if parsed.scheme != 'https' or parsed.netloc not in HOSTS:
                    raise GeoError('source')
                host = parsed.netloc
                if host not in self.connections:
                    connection = http.client.HTTPSConnection(
                        '127.0.0.1', self.port, timeout=4, context=self.context)
                    self.connections[host] = connection
                    connection.set_tunnel(host,443)
                connection = self.connections[host]
                if connection.sock is None:
                    connection.connect()
                connection.sock.settimeout(10)
                path = parsed.path + ('?' + parsed.query if parsed.query else '')
                connection.request('GET',path,headers={'User-Agent':'fnOS-v2rayN-GeoFiles/1'})
                response = connection.getresponse()
                if response.status in (301,302,303,307,308) and response.getheader('Location'):
                    url = urljoin(url,response.getheader('Location'))
                    if len(response.read(65537)) > 65536:
                        connection.close()
                    continue
                if response.status in (408,500,502,503,504):
                    raise ConnectionError()
                if response.status != 200:
                    raise GeoError('http')
                size = response.getheader('Content-Length')
                data = response.read(LIMIT + 1)
                if len(data) > LIMIT:
                    raise GeoError('limit')
                if size is not None and len(data) != int(size):
                    raise http.client.IncompleteRead(data)
                return data
            raise GeoError('source')
        except Exception:
            if host in self.connections:
                self.connections.pop(host).close()
            raise


def valid(name: str, data: bytes) -> bool:
    if not 0 < len(data) <= LIMIT:
        return False
    if name.endswith('.srs'):
        if data[:3] != b'SRS' or len(data)<8 or data[3] not in range(1,6):
            return False
        try:
            stream = zlib.decompressobj()
            return bool(stream.decompress(data[4:], LIMIT)) and stream.eof and not stream.unused_data
        except zlib.error:
            return False
    if name in ('Country.mmdb','geoip.metadb'):
        return len(data) >= 4096 and b'\xab\xcd\xefMaxMind.com' in data[-131072:]
    # GeoIPList and GeoSiteList are repeated length-delimited protobuf field 1.
    if len(data) < 4096:
        return False
    i = 0
    while i < len(data):
        if data[i] != 10:
            return False
        i += 1
        length = 0
        for shift in range(0,35,7):
            if i == len(data):
                return False
            b = data[i]
            i += 1
            length |= (b & 127) << shift
            if b < 128:
                break
        else:
            return False
        if length < 2 or i + length > len(data) or data[i] != 10:
            return False
        i += length
    return i == len(data)


def destination(root, name):
    return (root/'bin'/'srss' if name.endswith('.srs') else root/'bin') / name


def fingerprint(path):
    if path.is_symlink():
        raise GeoError('conflict')
    if not path.exists():
        return None
    st = path.stat()
    if not path.is_file() or st.st_size > LIMIT:
        raise GeoError('conflict')
    return st.st_ino, st.st_mtime_ns, st.st_size


def _downloads(files, get, report, deadline):
    # Requeue a slow file instead of exhausting all retries on a cold tunnel.
    todo = deque((name,0) for name in files)
    done = 0
    while todo:
        name,attempt = todo.popleft()
        if time.monotonic() >= deadline:
            raise GeoError('timeout',name)
        report({'done':done,'total':len(files),'file':name,'retry':attempt})
        try:
            data = get(files[name])
            if not valid(name,data):
                raise GeoError('invalid',name)
        except ssl.SSLCertVerificationError:
            raise GeoError('certificate',name) from None
        except GeoError as error:
            raise GeoError(error.code,name) from None
        except (OSError,http.client.HTTPException) as error:
            if attempt == 3:
                raise GeoError('timeout' if isinstance(error,TimeoutError) else 'connection',name) from None
            if not todo:
                time.sleep(.25 * (attempt+1))
            todo.append((name,attempt+1))
            continue
        done += 1
        yield name,data


def refresh(root, get, report, *, prepare=None):
    """Stage and validate the whole set before replacing any live file."""
    files = plan(root)
    folders = (root, root/'bin', root/'bin'/'srss')
    if any(folder.is_symlink() for folder in folders):
        raise GeoError('conflict')
    if prepare is None:
        folders[-1].mkdir(exist_ok=True)
    baseline = {name:fingerprint(destination(root,name)) for name in files}
    deadline = time.monotonic() + 125
    total = 0
    changed = []
    stage = prepare if prepare is not None else Path(tempfile.mkdtemp(prefix='.fn-geo-',dir=root/'bin'))
    # The one-click supervisor owns the outer temporary directory and removes
    # it after the single transaction. Standalone refresh owns its stage.
    retain = prepare is not None
    try:
        for name,data in _downloads(files,get,report,deadline):
            total += len(data)
            if total > LIMIT * 3:
                raise GeoError('limit')
            target = destination(root,name)
            if baseline[name] and fingerprint(target) == baseline[name]:
                with target.open('rb') as old:
                    if hashlib.file_digest(old,'sha256').digest() == hashlib.sha256(data).digest():
                        continue
            with (stage/name).open('xb') as output:
                output.write(data)
            changed.append(name)
        if (any(folder.is_symlink() for folder in folders) or plan(root) != files
                or any(fingerprint(destination(root,n)) != baseline[n] for n in files)):
            raise GeoError('conflict')
        if prepare is not None:
            with (stage/'ready.json').open('x',encoding='utf-8') as out:
                json.dump({'baseline':baseline,'changed':changed},out)
            return len(files),len(changed)
        committed = []
        try:
            for name in changed:
                target = destination(root,name)
                if fingerprint(target) != baseline[name]:
                    raise GeoError('conflict')
                if baseline[name]:
                    os.link(target,stage/('old-'+name))
                os.replace(stage/name,target)
                committed.append(name)
        except BaseException:
            try:
                for name in reversed(committed):
                    target = destination(root,name)
                    if baseline[name]:
                        os.replace(stage/('old-'+name),target)
                    else:
                        target.unlink()
            except OSError:
                retain = True
                raise GeoError('restore') from None
            raise
        return len(files),len(changed)
    finally:
        if not retain:
            shutil.rmtree(stage,ignore_errors=True)


def publish_prepared(root, stage, count):
    """Apply a validated batch as the desktop user, inside the profile transaction."""
    folders = (root,root/'bin',root/'bin'/'srss',stage)
    manifest = stage/'ready.json'
    if (any(path.is_symlink() for path in folders) or manifest.is_symlink()
            or not manifest.is_file() or manifest.stat().st_size > 65536):
        raise GeoError('conflict')
    ready = json.loads(manifest.read_text(encoding='utf-8'))
    expected = ready['baseline']
    changed = ready['changed']
    files = plan(root)
    if (set(files) != set(expected) or len(changed) != count or len(set(changed)) != count
            or not set(changed).issubset(files)):
        raise GeoError('conflict')
    for name in files:
        fp = fingerprint(destination(root,name))
        if (list(fp) if fp else None) != expected[name]:
            raise GeoError('conflict',name)
    for name in changed:
        source = stage/name
        if not fingerprint(source) or not valid(name, source.read_bytes()):
            raise GeoError('invalid',name)
    folders[2].mkdir(exist_ok=True)
    for name in changed:
        os.replace(stage/name,destination(root,name))


def main():
    if os.geteuid() == 0:
        raise SystemExit('GeoFiles must run as the desktop user')
    os.umask(0o077)
    def stop(*_):
        raise SystemExit(1)
    signal.signal(signal.SIGTERM,stop)
    def report(data):
        print(json.dumps(data),flush=True)
    client = Downloader(int(sys.argv[2]))
    try:
        prepare = Path(sys.argv[3]) if len(sys.argv)>3 else None
        count,changed = refresh(Path(sys.argv[1]),client.get,report,prepare=prepare)
        report({'total':count,'changed':changed})
    except GeoError as error:
        report({'error':error.code,'file':error.name})
        return 1
    except (ValueError,TypeError,AttributeError,sqlite3.Error):
        report({'error':'unsupported'})
        return 1
    except OSError:
        report({'error':'storage'})
        return 1
    finally:
        client.close()
    return 0


if __name__=='__main__':
    sys.exit(main())
