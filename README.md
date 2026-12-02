# Blockchains and Cryptocurrency

Python coursework from Fall 2024. The runnable demo builds a short blockchain from signed transactions and shows how unspent transaction outputs (UTXOs) move between owners.

## Run the demo

From the repository root, create a Python 3 environment and install the pinned dependencies.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python driver.py
```

The driver creates a genesis block with 100 demo coins, transfers them to a second account, then splits that output into a 50-coin payment and 50 coins in change. It mines two blocks and prints their hashes, nonces, and transaction outputs. Keys are generated on each run, so the hashes and nonces vary.

## Code guide

| Path | Contents |
| --- | --- |
| [`driver.py`](driver.py) | End-to-end transaction and mining demo |
| [`submission.py`](submission.py) | Course submission with UTXOs, Ed25519 signatures via PyNaCl, and SHA-256 proof of work |
| [`blockchain/`](blockchain/) | Modular versions of the block, transaction, and chain types |
| [`network/`](network/) and [`nodes/`](nodes/) | In-process network and node scaffolding |

The multi-node simulation in [`main.py`](main.py) is a course scaffold. Use `driver.py` to run the complete demo.
