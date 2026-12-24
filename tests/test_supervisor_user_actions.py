"""User-facing state and import contracts without processes or kernel writes."""
from pathlib import Path
import json
import sys
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock, patch
import time

try:
    import pwd
except ImportError:
    sys.modules.setdefault('pwd', types.SimpleNamespace())
from runtime.supervisor import Supervisor


class UserActionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        s = self.s = Supervisor.__new__(Supervisor)
        s.var = Path(temporary.name);s.private = s.var / 'private';s.private.mkdir()
        s.ui = s.var / 'ui';s.profile = s.var / 'p';s.base = s.var / 'base'
        s.app = 'v2rayn';s.meta = {'title': 'v2rayN', 'socks_port': 10808}
        s.current = {'path': 'payload', 'version': '7.25.6'}
        s.account = types.SimpleNamespace(pw_uid=1);s.message = '';s.last_update = None
        s.network_operation = None;s.updating = False;s.lock = threading.RLock();s.closing = threading.Event()
        self.state = {'active': False, 'owned': True, 'owner': 'v2rayn', 'phase': 'stopped',
                      'cleanup_verified': True, 'needs_recovery': False, 'last_error': None}
        self.controller = Mock();self.controller.status.side_effect = lambda: dict(self.state)
        s.network = self.controller;s.network_controller = Mock(return_value=self.controller)

    def test_start_reports_pending_then_only_confirmed_active_state(self):
        observed = []
        def start():
            observed.append(self.s.status())
            self.state.update(active=True, phase='active', cleanup_verified=False)
        self.controller.start.side_effect = start
        result = self.s.network_on()
        self.assertEqual(observed[0]['network_phase'], 'starting')
        self.assertFalse(observed[0]['network_active'])
        self.assertTrue(result['network_active']);self.assertEqual(result['network_phase'], 'active')
        self.assertEqual(json.loads((self.s.private/'network-enabled.json').read_text()), {'enabled': True})

    def test_failed_start_does_not_publish_enabled_preference_or_fake_success(self):
        def fail():
            self.state.update(phase='error', needs_recovery=True, cleanup_verified=False, last_error='cleanup pending')
            raise RuntimeError('activation failed')
        self.controller.start.side_effect = fail
        with self.assertRaises(RuntimeError):self.s.network_on()
        result=self.s.status()
        self.assertFalse(result['network_active']);self.assertTrue(result['network_needs_recovery'])
        self.assertEqual(result['network_phase'], 'error');self.assertIsNone(self.s.network_operation)
        self.assertFalse((self.s.private/'network-enabled.json').exists())

    def test_stop_stays_active_while_pending_and_returns_confirmed_off(self):
        self.state.update(active=True, phase='active', cleanup_verified=False)
        observed=[]
        def stop():
            observed.append(self.s.status())
            self.state.update(active=False, phase='stopped', cleanup_verified=True)
        self.controller.stop.side_effect=stop
        result=self.s.network_off()
        self.assertTrue(observed[0]['network_active']);self.assertEqual(observed[0]['network_phase'],'stopping')
        self.assertFalse(result['network_active']);self.assertEqual(result['network_phase'],'stopped')

    def test_stop_does_not_touch_other_client_owner(self):
        self.state.update(active=True, owned=False, owner='clash', phase='active', cleanup_verified=False)
        result=self.s.network_off()
        self.controller.stop.assert_not_called()
        self.assertFalse(result['network_active']);self.assertEqual(result['network_owner'],'clash')

    def _socks_loss(self):
        self.state.update(phase='error', last_error='Desktop SOCKS service disconnected; restoring direct networking',
                          stopped_at=time.time())
        self.controller.maintain.side_effect = lambda: dict(self.state)
        self.preference = self.s.private / 'network-enabled.json'
        self.preference.write_text('{"enabled":true}')
        self.s.proxy_ready = Mock(return_value=True)
        self.s.network_on = Mock()

    def test_clean_socks_loss_waits_for_two_good_probes_then_retries_once(self):
        self._socks_loss()
        self.s.proxy_ready.side_effect = [False, True, False, True, True]
        for _ in range(4):
            self.s.maintain_network()
            self.assertEqual(self.s.status()['network_phase'], 'retrying')
            self.s.network_on.assert_not_called()
        self.s.maintain_network()
        self.s.maintain_network()
        self.s.network_on.assert_called_once()

    def test_never_restore_foreign_incomplete_manual_old_or_non_socks_failure(self):
        for changes in ({'owned': False, 'owner':'clash'}, {'needs_recovery': True}, {'cleanup_verified': False},
                        {'stopped_at': time.time()-100}, {'last_error': 'management route changed'},
                        {'last_error': 'Forwarding core exited'}, {'phase':'stopped'}, {'active':True}, {}):
            with self.subTest(changes=changes):
                self.state.update(active=False, owned=True, owner='v2rayn', needs_recovery=False, cleanup_verified=True)
                self._socks_loss()
                self.state.update(changes)
                if not changes:
                    self.s.network_off()
                for _ in range(3):
                    self.s.maintain_network()
                self.s.network_on.assert_not_called()
                self.assertNotEqual(self.s.status()['network_phase'], 'retrying')

    def test_manual_disable_while_starting_cancels_saved_enable(self):
        self._socks_loss()
        self.s.closing = Mock()
        self.s.closing.wait.return_value = False
        self.s.closing.is_set.return_value = False
        self.s.proxy_ready.side_effect = lambda: (self.preference.write_text('{"enabled":false}'), True)[1]
        self.s.resume_network()
        self.s.network_on.assert_not_called()

    def test_boot_resume_only_claims_clean_idle_state(self):
        self._socks_loss()
        self.s.closing=Mock()
        self.s.closing.wait.return_value=False
        self.s.closing.is_set.return_value=False
        for phase,reason in [('error','Forwarding core exited'),('error',self.state['last_error']),
                             ('stopping',None),('starting',None),('reconnecting',None),('stopped','failed')]:
            self.state.update(phase=phase,last_error=reason)
            self.s.resume_network()
            self.s.network_on.assert_not_called()
        self.state.update(phase='stopped',last_error=None)
        self.s.resume_network()
        self.s.network_on.assert_called_once()

    def test_manual_off_during_download_is_kept_even_if_recovery_already_finished(self):
        self.s.updating=True
        self.state.update(active=True,phase='active',cleanup_verified=False)
        self.s.action({'action':'network_off'})
        self.controller.stop.assert_called_once()
        self.assertFalse(self.s.network_enabled())

    def test_short_socks_loss_is_visible_and_the_current_owner_can_cancel(self):
        self.state.update(phase='reconnecting', cleanup_verified=False)
        current = self.s.status()
        self.assertEqual(current['network_owner'], 'v2rayn')
        self.assertFalse(current['network_active'])
        self.s.network_off()
        self.controller.stop.assert_called_once()
        self.assertFalse(json.loads((self.s.private/'network-enabled.json').read_text())['enabled'])

    def test_recovered_guardian_replaces_stale_enabled_summary(self):
        self.s.message='本机与 Docker 网络接管已启动'
        self.controller.maintain.return_value={'phase':'stopped','cleanup_verified':True,'recovered':True}
        self.s.maintain_network()
        self.assertEqual(self.s.message,'网络接管已停止，直连已恢复')

    def test_geofiles_action_is_v2rayn_only_and_does_not_stop_the_network(self):
        self.s.app='clash'
        with self.assertRaises(ValueError):self.s.action({'action':'update_geo'})
        self.s.app='v2rayn'
        self.s.updating=True
        with self.assertRaisesRegex(ValueError,'更新进行中'):self.s.action({'action':'update_geo'})
        self.s.stop_process=Mock()
        self.s.user='fixture';self.s.env={}
        with patch('runtime.supervisor.geofiles.run_worker',return_value=(20,2)):
            self.s.update_job(geo=True)
        self.s.stop_process.assert_not_called()
        self.controller.stop.assert_not_called()
        self.assertEqual(self.s.read_update_result()['result'],'geo_updated')
        self.assertEqual(self.s.last_update['changed'],2)
        self.assertEqual(self.s.last_update['total'],20)
        self.assertFalse(self.s.updating)

    def test_failed_geofiles_never_reports_success(self):
        from runtime import geofiles
        self.s.user='fixture';self.s.env={}
        self.s.updating=True
        with patch('runtime.supervisor.geofiles.run_worker',side_effect=geofiles.GeoError('timeout','geosite-google.srs')):
            self.s.update_job(geo=True)
        result=self.s.read_update_result()
        self.assertFalse(result['success'])
        self.assertIn('geosite-google.srs',result['error'])
        self.assertIn('超时',result['error'])
        self.controller.stop.assert_not_called()

    def test_other_owner_cannot_be_described_as_global_direct_networking(self):
        self.state.update(active=True, owned=False, owner='clash', phase='active', cleanup_verified=False)
        self.s.message='网络接管已停止，直连已恢复：old error'
        result=self.s.status()
        self.assertEqual(result['network_owner'],'clash')
        self.assertNotIn('直连已恢复',result['message'])
        self.assertIn('Clash Verge Rev',result['message'])

    def test_vmess_link_is_forwarded_to_native_clipboard_without_protocol_restriction(self):
        self.s.as_user=Mock(return_value=types.SimpleNamespace(stdout='123\n'))
        content='vmess://eyJ2IjoiMiJ9'
        result=self.s.import_nodes({'format':'share-links','content':content})
        self.assertEqual(self.s.as_user.call_args_list[0].kwargs['input'],content.encode())
        self.assertEqual(result['format'],'share-links')
        self.assertIn('确认导入结果',result['message'])

    def test_cross_client_import_formats_fail_before_any_dispatch(self):
        self.s.as_user=Mock()
        for app,fmt,content in [('v2rayn','clash','proxies: []'),('clash','share-links','vmess://example')]:
            self.s.app=app
            with self.subTest(app=app),self.assertRaises(ValueError):
                self.s.import_nodes({'format':fmt,'content':content})
        self.s.as_user.assert_not_called()

    def test_desktop_input_uses_user_stdin_and_never_echoes_content(self):
        self.s.as_user=Mock()
        for app in ('v2rayn','clash'):
            self.s.app=app
            for action in ('paste','import'):
                content = 'https://example.invalid/path?fixture=%2F+&a=2' if action=='import' else ' 带空格\n'
                result = self.s.action({'action':action,'format':'subscription','content':content})
                call = self.s.as_user.call_args
                self.assertEqual(call.args[0][-1], 'paste' if action=='paste' else
                                 'v2rayn-import' if app=='v2rayn' else 'clash-subscription')
                self.assertEqual(call.kwargs['input'],content.encode())
                self.assertNotIn(content,str(call.args))
                self.assertNotIn(content,str(result))
                self.assertEqual(self.s.message,'')
        self.s.as_user.side_effect = OSError('sensitive-marker')
        with self.assertRaises(ValueError) as caught:
            self.s.action({'action':'import','format':'subscription','content':'https://example.invalid/sensitive-marker'})
        self.assertNotIn('sensitive-marker',str(caught.exception))

    def test_invalid_input_and_update_in_progress_never_touch_desktop(self):
        self.s.as_user=Mock()
        for app in ('v2rayn','clash'):
            self.s.app=app
            for content in ('',None,'bad\0','字'*350000):
                with self.assertRaises(ValueError):
                    self.s.action({'action':'paste','content':content})
            with self.assertRaises(ValueError):
                self.s.action({'action':'import','format':'subscription','content':'vmess://fixture'})
        self.s.updating=True
        with self.assertRaises(ValueError):
            self.s.action({'action':'paste','content':'no'})
        self.s.as_user.assert_not_called()

    def test_paste_never_queues_across_desktop_restart(self):
        self.s.as_user=Mock()
        self.s.lock=threading.Lock()
        with self.s.lock:
            for action in ('paste','import'):
                with self.assertRaisesRegex(ValueError,'确认窗口'):
                    self.s.action({'action':action,'format':'subscription','content':'https://example.invalid'})
        self.s.as_user.assert_not_called()

    def test_invalid_yaml_error_never_echoes_node_content(self):
        self.s.app='clash';self.s.transaction=Mock()
        secret='unit-test-configuration-marker'
        with self.assertRaises(ValueError) as result:
            self.s.import_nodes({'format':'clash','content':'proxies: [\n  '+secret+': ['})
        self.assertNotIn(secret,str(result.exception));self.assertIn('YAML 配置格式不正确',str(result.exception))
        self.s.transaction.assert_not_called()


if __name__=='__main__':
    unittest.main()
