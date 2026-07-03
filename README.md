# abiextract-cli

ABI files are useful, but grepping a 4000-line token ABI for one selector is miserable. This pulls the function selectors and event topics out with nothing but the Python stdlib.

## What it does

- reads a JSON array exported by solc, ethers, or cast
- hashes canonical signatures with Keccak-256
- prints `selector  signature` for functions
- prints `topic  signature` for events
- handles tuple inputs, tuple arrays, and fixed arrays
- emits machine-readable JSON with `--json`

## Usage

```sh
python abiextract.py token.abi.json --selectors
```

```text
0x70a08231  balanceOf(address)
0xa9059cbb  transfer(address,uint256)
```

Event topics are the same call with a different flag:

```sh
python abiextract.py token.abi.json --events
```

No flag prints both groups. `--selectors` and `--events` are mutually exclusive. `--json` returns objects with `signature`, `selector` or `topic`, and basic ABI metadata.

## Caveats

- the input must be a top-level JSON array
- overloaded functions keep their full signature, so both rows show up
- Keccak is implemented locally; there is no `web3` or `eth-hash` dependency
- custom errors and fallback entries are ignored
- exit code 2 means the file was missing, unreadable, or not a JSON array

## Tests

```sh
python -m unittest discover -s tests -t . -v
```
