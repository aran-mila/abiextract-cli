'''ABI selector and event topic extraction using only the Python stdlib.'''

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

MASK = (1 << 64) - 1
RATE = 136

RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rol(value: int, shift: int) -> int:
    if shift == 0:
        return value & MASK
    return ((value << shift) | (value >> (64 - shift))) & MASK


def _keccak_f(state: list[int]) -> None:
    for rc in RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                lane = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y])
                state[x + 5 * y] = lane & MASK
        state[0] = (state[0] ^ rc) & MASK


def keccak_256(data: bytes) -> bytes:
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % RATE:
        padded.append(0)
    padded[-1] ^= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), RATE):
        block = padded[offset:offset + RATE]
        for i in range(RATE // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], 'little')
        _keccak_f(state)
    out = bytearray()
    for lane in state[:4]:
        out.extend(lane.to_bytes(8, 'little'))
    return bytes(out)


def canonical_type(param: dict[str, Any]) -> str:
    raw = param.get('type', '')
    if raw.startswith('tuple'):
        suffix = raw[5:]
        components = param.get('components') or []
        inner = ','.join(canonical_type(item) for item in components)
        return f'({inner}){suffix}'
    aliases = {
        'uint': 'uint256',
        'int': 'int256',
        'fixed': 'fixed128x18',
        'ufixed': 'ufixed128x18',
    }
    return aliases.get(raw, raw)


def signature(entry: dict[str, Any]) -> str:
    name = entry.get('name')
    if not isinstance(name, str) or not name:
        raise ValueError('ABI entry is missing a name')
    inputs = entry.get('inputs') or []
    return name + '(' + ','.join(canonical_type(item) for item in inputs) + ')'


def selector_for(sig: str) -> str:
    return '0x' + keccak_256(sig.encode('utf-8'))[:4].hex()


def topic_for(sig: str) -> str:
    return '0x' + keccak_256(sig.encode('utf-8')).hex()


def _entries(abi: list[dict[str, Any]], kind: str):
    for entry in abi:
        if entry.get('type') == kind:
            yield entry


def extract_functions(abi: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for entry in _entries(abi, 'function'):
        if not entry.get('name'):
            continue
        sig = signature(entry)
        rows.append({
            'name': entry.get('name'),
            'signature': sig,
            'selector': selector_for(sig),
            'state_mutability': entry.get('stateMutability', ''),
        })
    return rows


def extract_events(abi: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for entry in _entries(abi, 'event'):
        if not entry.get('name'):
            continue
        sig = signature(entry)
        rows.append({
            'name': entry.get('name'),
            'signature': sig,
            'topic': topic_for(sig),
            'anonymous': bool(entry.get('anonymous', False)),
        })
    return rows


def load_abi(path: Path) -> list[dict[str, Any]]:
    raw = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(raw, list):
        raise ValueError('ABI file must contain a JSON array')
    return [entry for entry in raw if isinstance(entry, dict)]


def render_text(functions: list[dict[str, Any]], events: list[dict[str, Any]]) -> str:
    lines = []
    for row in functions:
        lines.append(row['selector'] + '  ' + row['signature'])
    for row in events:
        lines.append(row['topic'] + '  ' + row['signature'])
    return '\n'.join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='abiextract',
        description='Extract function selectors and event topics from ABI JSON.',
    )
    parser.add_argument('abi', type=Path, help='path to an ABI JSON array')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--selectors', action='store_true', help='show function selectors only')
    group.add_argument('--events', action='store_true', help='show event topics only')
    parser.add_argument('--json', action='store_true', help='emit JSON instead of text')
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        abi = load_abi(args.abi)
        show_functions = args.selectors or not (args.selectors or args.events)
        show_events = args.events or not (args.selectors or args.events)
        functions = extract_functions(abi) if show_functions else []
        events = extract_events(abi) if show_events else []
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 2
    if args.json:
        payload = {'functions': functions, 'events': events}
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        text = render_text(functions, events)
        if text:
            print(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
