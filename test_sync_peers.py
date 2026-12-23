import base64
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('sync_peers', 'sync-peers.py')
sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sync)


def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()


class SyncTests(unittest.TestCase):
    settings = {'region': 'ca-west-1', 'address': '192.168.9.1/24', 'port': 53,
                'peerPath': '/mondoxs2/test/peers', 'secretId': 'test-key'}

    def parameter(self, ip='192.168.9.2', public_key=None):
        return {'Name': self.settings['peerPath'] + '/' + ip,
                'Value': json.dumps({'allowedIPs': ip + '/32', 'publicKey': public_key or key(2), 'presharedKey': key(3)})}

    def test_render_and_empty_revoke(self):
        result = sync.render(self.settings, key(1), [self.parameter()], 'ens5')
        self.assertIn('ListenPort = 53', result)
        self.assertIn('PrivateKey = ' + key(1), result)
        self.assertIn('AllowedIPs = 192.168.9.2/32', result)
        self.assertIn('PresharedKey = ' + key(3), result)
        self.assertIn('-o ens5 -j MASQUERADE', result)
        self.assertIn('-d 169.254.0.0/16 -j DROP', result)
        self.assertNotIn('[Peer]', sync.render(self.settings, key(1), [], 'ens5'))

    def test_reject_invalid_or_duplicate_peers(self):
        for parameters in ([self.parameter('192.168.9.1')], [self.parameter('192.168.10.2')],
                           [self.parameter(), self.parameter('192.168.9.3')],
                           [self.parameter(public_key='injected\n[Interface]')]):
            with self.subTest(parameters=parameters), self.assertRaises(ValueError):
                sync.render(self.settings, key(1), parameters, 'ens5')

    def test_live_sync_does_not_restart_and_failed_fetch_keeps_old_config(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(sync, 'CONFIG', pathlib.Path(directory)):
            (sync.CONFIG / 'mondoxs.json').write_text(json.dumps(self.settings))
            target = sync.CONFIG / 'wg0.conf'
            target.write_text('old configuration')
            with patch.object(sync, 'aws', side_effect=RuntimeError('offline')):
                with self.assertRaises(RuntimeError):
                    sync.main()
            self.assertEqual(target.read_text(), 'old configuration')
            with patch.object(sync, 'aws', side_effect=[{}, {'Parameters': [self.parameter()]}, {'SecretString': key(1)}]), \
                    patch.object(sync.subprocess, 'check_output', return_value='default via 192.0.2.1 dev ens5'), \
                    patch.object(sync.subprocess, 'call', return_value=0), \
                    patch.object(sync.subprocess, 'run') as run:
                sync.main()
            self.assertEqual([call.args[0][0:3] for call in run.call_args_list],
                             [['wg-quick', 'strip', run.call_args_list[0].args[0][2]], ['wg', 'syncconf', 'wg0']])
            self.assertIn('[Peer]', target.read_text())
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_boot_only_starts_wireguard_after_complete_config(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(sync, 'CONFIG', pathlib.Path(directory)):
            (sync.CONFIG / 'mondoxs.json').write_text(json.dumps(self.settings))
            with patch.object(sync, 'aws', side_effect=[{}, {'Parameters': []}, {'SecretString': key(1)}]), \
                    patch.object(sync.subprocess, 'check_output', return_value='default via 192.0.2.1 dev ens5'), \
                    patch.object(sync.subprocess, 'call', return_value=1), \
                    patch.object(sync.subprocess, 'run') as run:
                sync.main()
            self.assertIn('PrivateKey = ' + key(1), (sync.CONFIG / 'wg0.conf').read_text())
            run.assert_called_once_with(['systemctl', 'start', 'wg-quick@wg0.service'], check=True)


if __name__ == '__main__':
    unittest.main()
