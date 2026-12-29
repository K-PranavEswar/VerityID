"""Validate saved models and deployment before accepting sign-ins."""

from time import sleep

from app.database import Session
from app.models import ModelRegistry
from app.services.blockchain_service import Registry, Unavailable
from ml.inference.predictor import load_model


def main():
    with Session() as db:
        active = db.query(ModelRegistry).filter_by(model_status="Active").one_or_none()
        if not active:
            raise SystemExit("Select a saved GraphSAGE model before startup.")
        load_model(active.model_version)
        print("GraphSAGE loaded", active.model_version)
    for attempt in range(25):
        try:
            registry = Registry()
            signer = registry.web3.eth.account.from_key(registry.config["key"]).address
            if (
                signer.lower() != registry.meta["issuer_address"].lower()
                or not registry.contract.functions.hasRole(
                    registry.contract.functions.ISSUER_ROLE().call(), signer
                ).call()
            ):
                raise SystemExit("The configured signer cannot issue credentials.")
            print("Verified registry and issuer authorization", registry.address)
            return
        except Unavailable:
            if attempt == 24:
                raise
            sleep(1)


if __name__ == "__main__":
    main()
