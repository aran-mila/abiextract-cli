import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import abiextract

SAMPLE = [{'type': 'function', 'name': 'ping', 'inputs': [], 'stateMutability': 'view'}]


class CliEdgeTest(unittest.TestCase):
    def _abi_file(self, payload):
        handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8')
        json.dump(payload, handle)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return Path(handle.name)

    def test_default_prints_both_groups(self):
        payload = SAMPLE + [
            {'type': 'event', 'name': 'Ping', 'inputs': [{'name': 'who', 'type': 'address'}]}
        ]
        out = io.StringIO()
        with redirect_stdout(out):
            code = abiextract.main([str(self._abi_file(payload))])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn('ping()', text)
        self.assertIn('Ping(address)', text)

    def test_bad_abi_returns_two(self):
        handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8')
        handle.write(json.dumps({'not': 'an array'}))
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            code = abiextract.main([handle.name])
        self.assertEqual(code, 2)
        self.assertIn('JSON array', err.getvalue())


if __name__ == '__main__':
    unittest.main()
