"""Official release staging and verification; all mutable release paths are root-owned."""
from __future__ import annotations

import hashlib
import errno
import http.client
import json
import os
from pathlib import Path
import shutil
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


class ShortDownload(ValueError):
    """A remote close without Content-Length can look like a normal EOF."""


def _temporary(error):
    if isinstance(error, urllib.error.HTTPError):
        return error.code in (408, 500, 502, 503, 504)
    if isinstance(error, urllib.error.URLError):
        return _temporary(error.reason)
    return isinstance(error, (TimeoutError, ConnectionError, ssl.SSLEOFError,
                              http.client.IncompleteRead, ShortDownload))


def retry(operation, *, cancel=None, on_retry=None):
    """Retry only transient errors and keep the original network path."""
    for attempt in range(3):
        if cancel is not None and cancel.is_set():
            raise RuntimeError('Application is stopping')
        try:
            return operation()
        except Exception as error:
            if attempt == 2 or not _temporary(error):
                raise
            if on_retry:
                on_retry(attempt + 1)
            delay = .4 * (attempt + 1)
            if cancel is not None:
                cancel.wait(delay)
            else:
                time.sleep(delay)


def error_text(error):
    """Never forward a signed redirect, user URL, file path or raw exception."""
    if isinstance(error, urllib.error.HTTPError):
        if error.code in (403, 429):
            return 'GitHub 限制了请求，请稍后再试'
        return f'下载服务器返回 HTTP {error.code}'
    if isinstance(error, urllib.error.URLError):
        return error_text(error.reason)
    if isinstance(error, ssl.SSLCertVerificationError):
        return 'TLS 证书校验失败，请检查系统时间和网络'
    if isinstance(error, ssl.SSLError) or 'TLS/SSL' in str(error):
        return 'TLS 连接中断，请检查节点后重试'
    if isinstance(error, TimeoutError):
        return '下载超时，请检查节点后重试'
    if isinstance(error, (ShortDownload, http.client.IncompleteRead)):
        return '下载中断，文件不完整，请重试'
    if isinstance(error, ValueError):
        return '版本信息或文件校验未通过'
    if isinstance(error, OSError) and error.errno == errno.ENOSPC:
        return '存储空间不足'
    if isinstance(error, OSError):
        return '连接或文件读写失败，请检查节点和可用空间'
    return '操作未完成，请检查应用状态后重试'


class _LocalProxy(urllib.request.ProxyHandler):
    """Route every HTTPS request, including redirects, through the requested port."""
    def proxy_open(self, req, proxy, protocol):
        # The default handler consults system proxy exceptions even when the
        # caller explicitly requested this client. Never silently go direct.
        req.set_proxy(proxy,'http')
        return None


class _GitHubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != 'https' or parsed.netloc not in {
                'api.github.com', 'github.com', 'release-assets.githubusercontent.com',
                'objects.githubusercontent.com', 'raw.githubusercontent.com'}:
            raise ValueError('Unexpected release redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_json(url: str, proxy_port: int | None = None) -> dict:
    with open_url(url, proxy_port) as response:
        body = response.read(4 * 1024 * 1024 + 1)
        if len(body) > 4 * 1024 * 1024:
            raise ValueError('Upstream metadata exceeds limit')
        return json.loads(body)


def open_url(url: str, proxy_port: int | None = None):
    if not url.startswith(('https://api.github.com/repos/', 'https://github.com/')):
        raise ValueError('Only official GitHub HTTPS upstream URLs are accepted')
    if proxy_port is not None and (type(proxy_port) is not int or not 1024 <= proxy_port <= 65535):
        raise ValueError('Invalid mixed port')
    proxies = {'https': f'127.0.0.1:{proxy_port}'} if proxy_port is not None else {}
    opener = urllib.request.build_opener(_LocalProxy(proxies), _GitHubRedirect(),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url, headers={'User-Agent': 'fnOS-Native-Proxy-Apps/1.0', 'Accept': 'application/vnd.github+json'})
    return opener.open(req, timeout=9 if url.startswith('https://api.github.com/') else 20)


def latest(adapter, proxy_port=None, *, cancel=None, on_retry=None):
    url = f'https://api.github.com/repos/{adapter.REPOSITORY}/releases/latest'
    release = retry(lambda: fetch_json(url, proxy_port), cancel=cancel, on_retry=on_retry)
    return adapter.release_asset(release)


def download(asset: dict, destination: Path, proxy_port=None, cancel=None, progress=None):
    expected_size = asset['size']
    deadline = time.monotonic() + 420
    def attempt():
        digest = hashlib.sha256()
        received = 0
        created = False
        try:
            if time.monotonic() >= deadline:
                raise TimeoutError()
            with open_url(asset['browser_download_url'], proxy_port) as response, destination.open('xb') as out:
                created = True
                while chunk := response.read(1024 * 1024):
                    if cancel is not None and cancel.is_set():
                        raise RuntimeError('Application is stopping')
                    if time.monotonic() >= deadline:
                        raise TimeoutError()
                    received += len(chunk)
                    if received > expected_size:
                        raise ValueError('Download exceeds declared release size')
                    digest.update(chunk)
                    out.write(chunk)
                    if progress:
                        progress(f'{received * 100 // expected_size}%')
            if received < expected_size:
                raise ShortDownload('Incomplete release download')
            if digest.hexdigest() != asset['sha256']:
                raise ValueError('Official release SHA256 verification failed')
            destination.chmod(0o600)
        except BaseException:
            if created:
                destination.unlink(missing_ok=True)
            raise
    retry(attempt, cancel=cancel, on_retry=lambda n: progress(f'重试 {n}/2') if progress else None)


def protect_staging(stage_dir):
    # fnOS volumes may carry inherited named-user ACLs. Keep unverified bytes
    # private and prevent new children from inheriting a writable ACL.
    if sys.platform=='linux':
        descriptor=os.open(stage_dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            for attribute in ('system.posix_acl_default','system.posix_acl_access'):
                try:os.removexattr(descriptor,attribute)
                except OSError as error:
                    if error.errno not in (errno.ENODATA,errno.ENOTSUP,errno.EOPNOTSUPP):raise
            os.fchmod(descriptor,0o700)
        finally:os.close(descriptor)


def newer(latest, installed):
    return not installed or tuple(map(int, latest.split('.'))) > tuple(map(int, installed.split('.')))


def stage(adapter, releases_dir: Path, proxy_port=None, cancel=None, compatibility_dir=None,
          *, current=None, current_core=None, progress=None, assets=None):
    from adapters import mihomo
    report = progress or (lambda _message: None)
    def metadata(source, label):
        report(label)
        return latest(source, proxy_port, cancel=cancel, on_retry=lambda n: report(f'{label} · 重试 {n}/2'))
    if assets is None:
        asset = metadata(adapter, '检查客户端版本')
        helper = metadata(mihomo, '检查网络组件版本')
    else:
        asset, helper = assets
    same_gui = current is not None and current['version'] == asset['version']
    same_helper = current_core is not None and current_core['version'] == helper['version']
    if assets is not None:
        # A release may be withdrawn while a newer local version is in use.
        same_gui = current is not None and not newer(asset['version'], current['version'])
        same_helper = current_core is not None and not newer(helper['version'], current_core['version'])
    if same_gui and same_helper:
        return None
    stage_dir = releases_dir / (asset['version'] + '-' + uuid.uuid4().hex[:10])
    stage_dir.mkdir(mode=0o700)
    archive = stage_dir / asset['name']
    try:
        protect_staging(stage_dir)
        if same_gui:
            network_core = stage_network_core(stage_dir, proxy_port, cancel, asset=helper, progress=report)
            stage_dir.chmod(0o755)
            return {**current, 'network_core': network_core}
        report('下载客户端')
        download(asset, archive, proxy_port, cancel=cancel, progress=lambda part: report('下载客户端 · ' + part))
        report('校验并解压客户端')
        extracted = stage_dir / 'payload'
        adapter.extract(archive, extracted)
        if hasattr(adapter,'prepare_runtime'):
            if compatibility_dir is None:raise ValueError('Missing native compatibility resources')
            adapter.prepare_runtime(extracted,compatibility_dir)
        archive.unlink()
        network_core = current_core if same_helper else stage_network_core(
            stage_dir, proxy_port, cancel, asset=helper, progress=report)
        # Root owns release directories; users can execute but cannot replace
        # any binary that the supervisor may subsequently use with privileges.
        for directory, dirs, files in os.walk(extracted):
            Path(directory).chmod(0o755)
            for name in files:
                p = Path(directory) / name
                p.chmod(0o755 if p.stat().st_mode & 0o111 else 0o644)
        (stage_dir / 'release.json').write_text(json.dumps({k: asset[k] for k in ('version','name','size','sha256')}), encoding='utf-8')
        stage_dir.chmod(0o755)
        return {'path': str(extracted), 'version': asset['version'], 'sha256': asset['sha256'],
                'network_core': network_core}
    except BaseException:
        shutil.rmtree(stage_dir)
        raise


def stage_network_core(stage_dir: Path, proxy_port=None, cancel=None, *, asset=None, progress=None):
    from adapters import mihomo
    report = progress or (lambda _message: None)
    asset = asset or latest(mihomo,proxy_port,cancel=cancel)
    archive=stage_dir/asset['name']
    report('下载网络组件')
    download(asset,archive,proxy_port,cancel=cancel,progress=lambda part:report('下载网络组件 · ' + part))
    report('校验网络组件')
    folder=stage_dir/'network-core'
    result=mihomo.extract(archive,folder)
    binary=Path(result['executable'])
    with binary.open('rb') as source:digest=hashlib.file_digest(source,'sha256').hexdigest()
    archive.unlink()
    folder.chmod(0o755);binary.chmod(0o755)
    (folder/'source.json').write_text(json.dumps({k:asset[k] for k in ('version','name','size','sha256')}),encoding='utf-8')
    (folder/'source.json').chmod(0o644)
    return {'path':str(binary),'version':asset['version'],'sha256':digest}
