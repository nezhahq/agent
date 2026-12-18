import contextlib
import io
import tempfile
import unittest
from unittest.mock import patch

import requests
import sync_atomgit


class TestSyncDiagnostics(unittest.TestCase):
    def test_upload_failure_does_not_print_signed_url(self):
        output = io.StringIO()
        failure = requests.exceptions.ConnectionError('signed-url-test-marker')
        with tempfile.NamedTemporaryFile() as asset, patch.object(
            requests, 'get', side_effect=failure
        ) as get, patch('time.sleep'), contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit):
                sync_atomgit.upload_asset('test-only', 'v1', asset.name)
        self.assertEqual(get.call_count, 3)
        self.assertNotIn('signed-url-test-marker', output.getvalue())
        self.assertIn('ConnectionError', output.getvalue())

    def test_missing_release_prevents_upload(self):
        with patch.object(requests, 'get') as get, patch.object(
            sync_atomgit, 'upload_asset'
        ) as upload:
            get.return_value.raise_for_status.side_effect = requests.HTTPError()
            with self.assertRaises(requests.HTTPError):
                sync_atomgit.get_github_latest_release()
            upload.assert_not_called()
