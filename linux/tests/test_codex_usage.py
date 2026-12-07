"""Network-free unit tests for the Linux quota reader."""
import base64
from email.message import Message
import hashlib
from http.client import BadStatusLine
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.response import addinfourl

spec = importlib.util.spec_from_file_location('codex_usage', Path(__file__).resolve().parents[1] / 'codex_usage.py')
monitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(monitor)


class ParseTests(unittest.TestCase):
    def test_codex_uses_duration_not_position(self):
        data = monitor.parse_codex({'rate_limit': {'primary_window': {
            'limit_window_seconds': 604800, 'used_percent': 80, 'reset_at': 1700000000},
            'secondary_window': {'limit_window_seconds': 18000, 'used_percent': 15, 'reset_at': 1700000001}}})
        self.assertEqual(data['session']['used'], 15)
        self.assertEqual(data['weekly']['used'], 80)

    def test_codex_falls_back_to_position(self):
        data = monitor.parse_codex({'rate_limit': {
            'primary_window': {'used_percent': 30}, 'secondary_window': None}})
        self.assertEqual(data['session']['used'], 30)
        self.assertIsNone(data['weekly'])

    def test_codex_rejects_invalid_percentage(self):
        with self.assertRaises(monitor.MonitorError):
            monitor.parse_codex({'rate_limit': {'primary_window': {'used_percent': 104}}})

    def test_zai_parses_windows_and_reset_ms(self):
        data = monitor.parse_zai({'code': 200, 'success': True, 'data': {'limits': [
            {'type': 'CREDIT_LIMIT', 'unit': 6, 'percentage': 97, 'nextResetTime': 1700000001000},
            {'type': 'CREDIT_LIMIT', 'unit': 3, 'percentage': 25, 'nextResetTime': 1700000000000}]}})
        self.assertEqual(data['session']['reset'], 1700000000)
        self.assertEqual(data['weekly']['used'], 97)

    def test_missing_window_is_not_zero(self):
        data = monitor.parse_zai({'code': 200, 'success': True, 'data': {'limits': [
            {'type': 'CREDIT_LIMIT', 'unit': 6, 'percentage': 97}]}})
        self.assertIsNone(data['session'])

    def test_decrypt_linux_zcode_envelope(self):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            self.skipTest('cryptography not installed')
        secret = 'zcode-credential-fallback:linux:/home/example:example'
        key = hashlib.sha256(secret.encode()).digest()
        iv = b'123456789012'
        cipher = AESGCM(key).encrypt(iv, b'abc.def', None)
        encode = lambda b: base64.urlsafe_b64encode(b).decode().rstrip('=')
        credential = 'enc:v1:' + '.'.join(map(encode, (iv, cipher[-16:], cipher[:-16])))
        self.assertEqual(monitor.decode_zai(credential, home='/home/example', username='example'), 'abc.def')
        with self.assertRaises(monitor.MonitorError):
            monitor.decode_zai(credential, home='/home/other', username='example')

    def test_zai_oauth_decrypts_non_api_key_plaintext(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        secret = 'zcode-credential-fallback:linux:/home/example:example'
        key = hashlib.sha256(secret.encode()).digest()
        iv = b'123456789012'
        cipher = AESGCM(key).encrypt(iv, b'opaque-oauth-token', None)
        encode = lambda b: base64.urlsafe_b64encode(b).decode().rstrip('=')
        stored = 'enc:v1:' + '.'.join(map(encode, (iv, cipher[-16:], cipher[:-16])))
        self.assertEqual(
            monitor.decode_zai(stored, home='/home/example', username='example',
                               require_api_key=False),
            'opaque-oauth-token')
        with self.assertRaises(monitor.MonitorError):
            monitor.decode_zai(stored, home='/home/example', username='example')

class ZaiCredentialTests(unittest.TestCase):
    key = b'Synthetic_ID01.Test-secret02'

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.home = Path(root.name)
        home_patch = patch.object(monitor.Path, 'home', return_value=self.home)
        home_patch.start()
        self.addCleanup(home_patch.stop)
        self.key_path = self.home / '.config' / 'codex-usage-monitor' / 'zai-api-key'

    def write_key(self, value, mode=0o600):
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        self.key_path.write_bytes(value)
        self.key_path.chmod(mode)

    def assert_invalid_key(self):
        with (
            patch.object(monitor, 'read_json') as legacy,
            patch.object(monitor, 'http_json') as send,
        ):
            with self.assertRaisesRegex(monitor.MonitorError, r'^AUTH$'):
                monitor.fetch('zai')
            legacy.assert_not_called()
            send.assert_not_called()

    def test_zai_rejects_writable_home_before_credential_lookup(self):
        self.write_key(self.key)
        for mode in (0o720, 0o702):
            for key_present in (True, False):
                with self.subTest(mode=oct(mode), key_present=key_present):
                    if key_present:
                        self.write_key(self.key)
                    else:
                        self.key_path.unlink()
                    self.home.chmod(mode)
                    with patch.object(monitor.os, 'open', wraps=os.open) as open_path:
                        self.assert_invalid_key()
                    open_path.assert_called_once()
                    self.assertEqual(open_path.call_args.args[0], self.home)

    def test_zai_rejects_home_owned_by_untrusted_user(self):
        real_fstat = os.fstat
        home_info = self.home.stat()

        def other_home_owner(fd):
            info = real_fstat(fd)
            if (info.st_dev, info.st_ino) == (home_info.st_dev, home_info.st_ino):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=os.geteuid() + 1)
            return info

        with patch.object(monitor.os, 'fstat', side_effect=other_home_owner):
            self.assert_invalid_key()

    def test_zai_rejects_symlinked_home(self):
        self.write_key(self.key)
        alias = self.home / 'home-alias'
        alias.symlink_to(self.home, target_is_directory=True)
        with patch.object(monitor.Path, 'home', return_value=alias):
            self.assert_invalid_key()

    def test_zai_accepts_search_only_directories_for_key_and_fallback(self):
        self.write_key(self.key)
        legacy = self.home / '.zcode' / 'v2' / 'credentials.json'
        legacy.parent.mkdir(parents=True)
        legacy.write_text(json.dumps({'oauth:zai:access_token': 'enc:v1:synthetic'}),
                          encoding='utf-8')
        directories = (self.key_path.parent, self.key_path.parent.parent, self.home)
        try:
            for directory in directories:
                directory.chmod(0o100)
            with patch.object(monitor, 'decode_zai', return_value='synthetic-oauth') as decode:
                self.assertEqual(monitor.zai_credentials(), self.key.decode('ascii'))
                decode.assert_not_called()
            self.key_path.parent.chmod(0o700)
            self.key_path.unlink()
            self.key_path.parent.chmod(0o100)
            with patch.object(monitor, 'decode_zai', return_value='synthetic-oauth') as decode:
                self.assertEqual(monitor.zai_credentials(), 'synthetic-oauth')
                decode.assert_called_once_with('enc:v1:synthetic', require_api_key=False)
        finally:
            for directory in reversed(directories):
                directory.chmod(0o700)

    def test_explicit_key_takes_precedence(self):
        for ending, mode in ((b'', 0o600), (b'\n', 0o600), (b'\r\n', 0o400)):
            with self.subTest(ending=ending, mode=mode):
                self.write_key(self.key + ending, mode)
                with patch.object(monitor, 'read_json') as legacy:
                    self.assertEqual(monitor.zai_credentials(), self.key.decode('ascii'))
                    legacy.assert_not_called()
                if mode == 0o400:
                    self.key_path.chmod(0o600)

    def test_explicit_key_rejects_bad_content(self):
        for value in (b'', b'.secret', b'id.', b'id.secret.extra', b'id.se cret',
                      b' id.secret', b'id.secret\n\n', b'id.secret\r', b'id.\xff',
                      b'id.secret\x00', b'id.secret\nAuthorization: anything',
                      b'a' * monitor.ZAI_KEY_MAX_BYTES + b'.secret'):
            self.write_key(value)
            self.assert_invalid_key()

    def test_explicit_key_rejects_bad_modes(self):
        for mode in (0o000, 0o640, 0o644, 0o606, 0o700, 0o4600):
            with self.subTest(mode=oct(mode)):
                self.write_key(self.key, mode)
                self.assert_invalid_key()
                self.key_path.chmod(0o600)

    def test_explicit_key_rejects_wrong_owner(self):
        self.write_key(self.key)
        real_fstat = os.fstat

        def other_owner(fd):
            info = real_fstat(fd)
            if stat.S_ISREG(info.st_mode):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid + 1)
            return info

        with patch.object(monitor.os, 'fstat', side_effect=other_owner):
            self.assert_invalid_key()

    def test_explicit_key_rejects_regular_and_dangling_symlinks(self):
        self.write_key(self.key)
        target = self.home / 'synthetic-key'
        self.key_path.rename(target)
        self.key_path.symlink_to(target)
        self.assert_invalid_key()
        target.unlink()
        self.assert_invalid_key()

    def test_explicit_key_rejects_symlinked_or_writable_config_directory(self):
        self.write_key(self.key)
        config = self.key_path.parent.parent
        config.chmod(0o777)
        self.assert_invalid_key()
        config.chmod(0o700)
        target = self.home / 'alternate-config'
        config.rename(target)
        config.symlink_to(target, target_is_directory=True)
        self.assert_invalid_key()

    def test_explicit_key_rejects_directory_and_fifo(self):
        self.key_path.mkdir(parents=True)
        self.assert_invalid_key()
        self.key_path.rmdir()
        os.mkfifo(self.key_path, 0o600)
        self.assert_invalid_key()

    def test_explicit_key_open_errors_fail_closed(self):
        self.write_key(self.key)
        real_open = os.open

        def deny_key(path, *args, **kwargs):
            if path == self.key_path.name:
                raise PermissionError('synthetic denial')
            return real_open(path, *args, **kwargs)

        with patch.object(monitor.os, 'open', side_effect=deny_key):
            self.assert_invalid_key()

    def test_check_reports_status_only(self):
        with patch.dict(os.environ, {'CODEX_HOME': str(self.home)}):
            self.assertEqual(monitor.check_credentials()['zai_api_key_file'], 'absent')
            self.write_key(self.key)
            status = monitor.check_credentials()
            self.assertEqual(status['zai_api_key_file'], 'valid')
            self.assertNotIn(self.key.decode('ascii'), json.dumps(status))
            self.key_path.chmod(0o644)
            self.assertEqual(monitor.check_credentials()['zai_api_key_file'], 'invalid')

    def test_native_key_is_only_in_auth_header_and_quota_data_is_cached(self):
        self.write_key(self.key)
        payload = {'code': 200, 'success': True, 'data': {'limits': [
            {'type': 'CREDIT_LIMIT', 'unit': 3, 'percentage': 9,
             'ignored': self.key.decode('ascii')}]}}
        response = addinfourl(BytesIO(json.dumps(payload).encode()), Message(), monitor.ZAI_URL, 200)
        response.msg = 'OK'
        with (
            patch.dict(os.environ, {'XDG_CACHE_HOME': str(self.home / 'cache')}),
            patch.object(monitor.request, 'getproxies', return_value={}),
            patch.object(monitor.request.HTTPSHandler, 'https_open', return_value=response) as send,
            patch.object(monitor, 'read_json', wraps=monitor.read_json) as read,
        ):
            snapshot = monitor.collect(
                force=True, fetcher=lambda name: monitor.fetch(name) if name == 'zai' else None)
        cache = self.home / 'cache' / 'codex-usage-monitor' / 'quota.json'
        read.assert_called_once_with(cache)
        send.assert_called_once()
        req = send.call_args.args[0]
        self.assertEqual(req.full_url, monitor.ZAI_URL)
        self.assertEqual(req.get_header('Authorization'), 'Bearer ' + self.key.decode('ascii'))
        self.assertEqual(snapshot['zai']['data']['session']['used'], 9)
        self.assertNotIn(self.key, cache.read_bytes())

    def test_explicit_key_is_not_forwarded_on_redirect(self):
        self.write_key(self.key)
        headers = Message()
        headers['Location'] = 'https://redirect.invalid/' + self.key.decode('ascii')
        response = addinfourl(BytesIO(self.key), headers, monitor.ZAI_URL, 302)
        response.msg = 'Found'
        with (
            patch.object(monitor.request, 'getproxies', return_value={}),
            patch.object(monitor.request.HTTPSHandler, 'https_open', return_value=response) as send,
            self.assertRaisesRegex(monitor.MonitorError, r'^ERR$') as result,
        ):
            monitor.fetch('zai')
        self.assertIsNone(result.exception.__context__)
        send.assert_called_once()

    def test_zai_sanitizes_transport_errors(self):
        self.write_key(self.key)
        with (
            patch.object(monitor.request, 'getproxies', return_value={}),
            patch.object(monitor.request.HTTPSHandler, 'https_open',
                         side_effect=BadStatusLine(self.key.decode('ascii'))),
            self.assertRaisesRegex(monitor.MonitorError, r'^ERR$') as result,
        ):
            monitor.fetch('zai')
        self.assertIsNone(result.exception.__context__)

    def test_zai_oauth_uses_exact_zai_access_token_record(self):
        self.key_path.parent.mkdir(parents=True)
        values = {'oauth:zai:access_token': 'enc:v1:oauth',
                  'oauth:bigmodel:access_token': 'enc:v1:other',
                  'oauth:zai:user_info': 'enc:v1:info'}
        with (
            patch.object(monitor, 'read_json', return_value=values),
            patch.object(monitor, 'decode_zai', return_value='opaque-oauth') as decode,
        ):
            self.assertEqual(monitor.zai_credentials(), 'opaque-oauth')
            decode.assert_called_once_with('enc:v1:oauth', require_api_key=False)

    def test_zai_manual_api_key_preferred_over_oauth(self):
        values = {'account-provider:coding-plan:account:zai-individual:api-key': 'enc:v1:manual',
                  'oauth:zai:access_token': 'enc:v1:oauth'}
        with (
            patch.object(monitor, 'read_json', return_value=values),
            patch.object(monitor, 'decode_zai', return_value='key.secret') as decode,
        ):
            self.assertEqual(monitor.zai_credentials(), 'key.secret')
            decode.assert_called_once_with('enc:v1:manual')

    def test_zai_rejects_ambiguous_manual_accounts(self):
        values = {'account:zai-one:api-key': 'enc:v1:one',
                  'account:zai-two:api-key': 'enc:v1:two'}
        with patch.object(monitor, 'read_json', return_value=values):
            with self.assertRaisesRegex(monitor.MonitorError, '^AUTH$'):
                monitor.zai_credentials()

    def test_zai_does_not_decrypt_other_provider(self):
        with (
            patch.object(monitor, 'read_json', return_value={
                'oauth:bigmodel:access_token': 'enc:v1:other'}),
            patch.object(monitor, 'decode_zai') as decode,
        ):
            with self.assertRaisesRegex(monitor.MonitorError, '^AUTH$'):
                monitor.zai_credentials()
            decode.assert_not_called()

    def test_zai_fetch_sends_oauth_directly_to_quota_endpoint(self):
        response = {'code': 200, 'success': True, 'data': {'limits': [
            {'type': 'CREDIT_LIMIT', 'unit': 3, 'percentage': 9},
            {'type': 'CREDIT_LIMIT', 'unit': 6, 'percentage': 90}]}}
        with (
            patch.object(monitor, 'zai_credentials', return_value='oauth-credential') as creds,
            patch.object(monitor, 'http_json', return_value=response) as send,
        ):
            data = monitor.fetch('zai')
            creds.assert_called_once_with()
            send.assert_called_once_with(monitor.ZAI_URL, 'oauth-credential')
            self.assertEqual(data['session']['used'], 9)
            self.assertEqual(data['weekly']['used'], 90)

class DisplayAndCacheTests(unittest.TestCase):
    def test_genmon_colors_only_used_bar_segments(self):
        state = {
            'codex': {'data': {'session': {'used': 0, 'reset': None},
                               'weekly': {'used': 33, 'reset': None}},
                      'error': None},
            'zai': {'data': {'session': {'used': 9, 'reset': None},
                             'weekly': {'used': 90, 'reset': None}},
                    'error': None},
        }
        output = monitor.render_genmon(state)
        self.assertIn('5h 0% ┄┄┄┄┄', output)
        self.assertIn('<span foreground="#4bd68a" weight="bold">━━</span>', output)
        self.assertIn('<span foreground="#bd8aff" weight="bold">━</span>', output)
        self.assertIn('7d 90%', output)
        self.assertNotIn('&lt;span foreground=', output)

    def test_plain_tooltips_remain_uncolored(self):
        self.assertEqual(monitor.render_window({'used': 9}), '9% ━┄┄┄┄')
        self.assertEqual(monitor.render_window({'used': 0}, color='#4bd68a'),
                         '0% ┄┄┄┄┄')
        self.assertEqual(monitor.render_window(None, color='#4bd68a'), '--')

    def test_genmon_sanitizes_error_and_escapes_text(self):
        result = monitor.render_genmon({'codex': {'data': None, 'error': 'AUTH'},
                                        'zai': {'data': None, 'error': 'NET'}})
        self.assertIn('<txt>', result)
        self.assertIn('AUTH', result)
        self.assertNotIn('<script>', result)
        self.assertIn('USED', result)

    def test_cache_reuses_recent_data_and_marks_stale(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {'XDG_CACHE_HOME': root}):
            calls = []
            def ok(provider):
                calls.append(provider)
                return {'session': {'used': 25, 'reset': None}, 'weekly': None}
            first = monitor.collect(now=1000, fetcher=ok)
            self.assertEqual(calls, ['codex', 'zai'])
            second = monitor.collect(now=1100, fetcher=lambda name: self.fail('should be cached'))
            self.assertEqual(second['codex']['data'], first['codex']['data'])
            def fail(name):
                raise monitor.MonitorError('NET')
            third = monitor.collect(now=1400, fetcher=fail)
            self.assertEqual(third['codex']['data'], first['codex']['data'])
            self.assertEqual(third['codex']['error'], 'NET')
            self.assertEqual(third['codex']['updated_at'], 1000)
            self.assertEqual((Path(root) / 'codex-usage-monitor' / 'quota.json').stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
