import os
from pathlib import Path
from . import BACKEND


def settings():
    return {
        "rpc": os.getenv("BLOCKCHAIN_RPC_URL", "http://127.0.0.1:8545"),
        "chain_id": int(os.getenv("BLOCKCHAIN_CHAIN_ID", "31337")),
        "deployment": Path(
            os.getenv(
                "BLOCKCHAIN_DEPLOYMENT",
                BACKEND.parent / "blockchain/deployments/local.json",
            )
        ),
        "key": os.getenv("BLOCKCHAIN_PRIVATE_KEY", ""),
        "confirmations": max(1, int(os.getenv("BLOCKCHAIN_CONFIRMATIONS", "1"))),
    }
