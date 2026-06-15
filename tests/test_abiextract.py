import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import abiextract

TOKEN_ABI = [
    {
        'type': 'function',
        'name': 'transfer',
        'inputs': [
            {'name': 'to', 'type': 'address'},
            {'name': 'amount', 'type': 'uint256'},
        ],
        'outputs': [{'type': 'bool'}],
        'stateMutability': 'nonpayable',
    },
    {
        'type': 'function',
        'name': 'balanceOf',
        'inputs': [{'name': 'owner', 'type': 'address'}],
        'outputs': [{'type': 'uint256'}],
        'stateMutability': 'view',
    },
    {
        'type': 'event',
        'name': 'Transfer',
        'inputs': [
            {'name': 'from', 'type': 'address', 'indexed': True},
            {'name': 'to', 'type': 'address', 'indexed': True},
            {'name': 'value', 'type': 'uint256', 'indexed': False},
        ],
        'anonymous': False,
    },
    {'type': 'constructor', 'inputs': []},
]


class KeccakTest(unittest.TestCase):
    def test_transfer_selector(self):
        self.assertEqual(abiextract.selector_for('transfer(address,uint256)'), '0xa9059cbb')

    def test_balance_of_selector(self):
        self.assertEqual(abiextract.selector_for('balanceOf(address)'), '0x70a08231')

    def test_transfer_event_topic(self):
        sig = 'Transfer(address,address,uint256)'
        self.assertEqual(
            abiextract.topic_for(sig),
            '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef',
        )


class CanonicalTest(unittest.TestCase):
    def test_uint_alias(self):
        self.assertEqual(abiextract.canonical_type({'type': 'uint'}), 'uint256')

    def test_tuple_array(self):
        param = {
            'type': 'tuple[]',
            'components': [
                {'type': 'address'},
                {'type': 'uint'},
            ],
        }
        self.assertEqual(abiextract.canonical_type(param), '(address,uint256)[]')


class ExtractTest(unittest.TestCase):
    def test_functions(self):
        rows = abiextract.extract_functions(TOKEN_ABI)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]['selector'], '0xa9059cbb')
        self.assertEqual(rows[0]['state_mutability'], 'nonpayable')

    def test_events(self):
        rows = abiextract.extract_events(TOKEN_ABI)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['name'], 'Transfer')
        self.assertTrue(rows[0]['topic'].startswith('0xddf252ad'))

    def test_constructor_skipped(self):
        self.assertEqual(abiextract.extract_functions([{'type': 'constructor', 'inputs': []}]), [])


class CliTest(unittest.TestCase):
    def _abi_file(self, payload):
        handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False, encoding='utf-8')
        json.dump(payload, handle)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return Path(handle.name)

    def test_selectors_text(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = abiextract.main([str(self._abi_file(TOKEN_ABI)), '--selectors'])
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn('0xa9059cbb  transfer(address,uint256)', text)
        self.assertNotIn('Transfer(address', text)

    def test_events_json(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = abiextract.main([str(self._abi_file(TOKEN_ABI)), '--events', '--json'])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload['functions'], [])
        self.assertEqual(payload['events'][0]['signature'], 'Transfer(address,address,uint256)')


if __name__ == '__main__':
    unittest.main()
