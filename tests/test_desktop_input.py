"""Use only synthetic text, a loopback receiver, and mocked X11 commands."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from runtime import desktop_input as D


class DesktopInputTests(unittest.TestCase):
    def test_url_validation_preserves_signed_query(self):
        url = 'https://example.invalid:8443/a+b?src=%2F%3D&tag=测试#one'
        self.assertEqual(D.subscription_url(' \nHTTPS' + url[5:] + '\n'), url)
        self.assertEqual(D.subscription_url('http://example.invalid'), 'http://example.invalid')
        for value in [None, 'file:///a', 'vless://fixture', '//host', 'http://',
                      'https://a.invalid\nhttp://b.invalid', 'https://u:p@host',
                      'http://a\\b', 'http://[bad', 'https://x:0', 'https://a:99999',
                      'https://a/'+'x'*4096, 'http://a/\0']:
            with self.subTest(value=str(value)[:22]), self.assertRaises(ValueError):
                D.subscription_url(value)

    def test_clash_native_request_round_trip_and_redirect_refusal(self):
        received = []
        class Receiver(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                received.append((self.path, self.headers.get('x-instance-token')))
                self.send_response(200 if len(received) == 1 else 302)
                self.send_header('Location', '/unexpected')
                self.end_headers()
                self.wfile.write(b'ok')

        with tempfile.TemporaryDirectory() as tmp, HTTPServer(('127.0.0.1', 0), Receiver) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                record = Path(tmp) / 'instance.json'
                record.write_text(json.dumps({'port': server.server_port, 'token':'b'*64}))
                record.chmod(0o600)
                url = 'https://example.invalid:8443/a+b?k=%2F&label=示例#frag'
                with patch.object(os,'O_NOFOLLOW',0,create=True), patch.object(os,'O_NONBLOCK',0,create=True), \
                        patch.object(os,'geteuid',return_value=record.stat().st_uid,create=True), \
                        patch.object(D.stat,'S_IMODE',return_value=0o600), patch.object(D,'_check_listener') as check:
                    D.send_clash_subscription(url,record,202)
                    check.assert_called_once_with(202,server.server_port)
                    with self.assertRaises(RuntimeError):
                        D.send_clash_subscription(url,record,202)
                    check.side_effect = RuntimeError('wrong instance')
                    with self.assertRaises(RuntimeError):
                        D.send_clash_subscription(url,record,202)
                    record.write_text(json.dumps({'port': 99999, 'token': 'bad'}))
                    with self.assertRaises(ValueError):
                        D.send_clash_subscription(url,record,202)
                self.assertEqual(len(received),2)
                path, token = received[0]
                self.assertEqual(token,'b'*64)
                self.assertNotIn(token,path)
                self.assertEqual(urlsplit(path).path,'/commands/scheme')
                link = parse_qs(urlsplit(path).query)['param'][0]
                self.assertEqual(urlsplit(link).scheme,'clash')
                self.assertEqual(parse_qs(urlsplit(link).query)['url'],[url])
            finally:
                server.shutdown()
                worker.join(2)

    @unittest.skipUnless(Path('/proc/net/tcp').is_file(), 'Linux procfs required')
    def test_listener_owner_is_checked_on_linux(self):
        with HTTPServer(('127.0.0.1', 0), BaseHTTPRequestHandler) as server:
            D._check_listener(os.getpid(), server.server_port)
            with self.assertRaises((OSError, RuntimeError)):
                D._check_listener(0, server.server_port)

    def paste(self, main, focus_change=False):
        content = '  中文测试\n'.encode()
        owner = Mock()
        owner.stdin.__enter__ = Mock()
        owner.stdin.__exit__ = Mock()
        owner.poll.return_value = None
        replies = (['42\n', ''] if main else []) + ['42', '77' if focus_change else '42', '']
        with patch.object(D,'_tool',side_effect=replies) as command, \
                patch.object(D.subprocess,'Popen',return_value=owner) as start, \
                patch.object(D.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stdout=content)):
            if focus_change:
                with self.assertRaisesRegex(RuntimeError,'Focus'):
                    D.paste_text(content,main_window=main)
                owner.terminate.assert_called_once()
                self.assertNotIn('ctrl+v',str(command.call_args_list))
            else:
                D.paste_text(content,main_window=main)
                command.assert_called_with('xdotool','key','--clearmodifiers','ctrl+v')
            self.assertEqual('windowactivate' in str(command.call_args_list),main)
            owner.stdin.write.assert_called_once_with(content)
            self.assertNotIn(content.decode(),str(start.call_args))

    def test_regular_paste_preserves_active_dialog(self):
        self.paste(False)

    def test_import_targets_the_main_window(self):
        self.paste(True)

    def test_focus_change_cancels_keystroke(self):
        self.paste(False,focus_change=True)


if __name__ == '__main__':
    unittest.main()
