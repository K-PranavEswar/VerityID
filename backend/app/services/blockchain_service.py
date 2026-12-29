import json
from datetime import datetime, timezone
from web3 import Web3
from ..config.blockchain import settings


class Unavailable(Exception):
    pass


def hexstr(value):
    return Web3.to_hex(value)


def date(value):
    return datetime.fromtimestamp(value, timezone.utc).replace(tzinfo=None)


class Registry:
    def __init__(self):
        self.config = settings()
        try:
            self.meta = json.loads(self.config["deployment"].read_text())
            self.web3 = Web3(
                Web3.HTTPProvider(
                    self.config["rpc"],
                    request_kwargs={"timeout": 4},
                    exception_retry_configuration=None,
                )
            )
            if (
                self.web3.eth.chain_id != self.config["chain_id"]
                or self.meta["chain_id"] != self.config["chain_id"]
            ):
                raise Unavailable("Blockchain network does not match configuration")
            self.address = Web3.to_checksum_address(self.meta["contract_address"])
            self.contract = self.web3.eth.contract(
                address=self.address, abi=self.meta["abi"]
            )
            if (
                hexstr(Web3.keccak(self.web3.eth.get_code(self.address)))
                != self.meta["code_hash"]
            ):
                raise Unavailable("Registry bytecode does not match deployment")
            if (
                hexstr(self.contract.functions.deploymentId().call())
                != self.meta["deployment_id"]
            ):
                raise Unavailable(
                    "Registry instance changed; reconcile the local network configuration"
                )
            if (
                hexstr(self.web3.eth.get_block(self.meta["block_number"])["hash"])
                != self.meta["block_hash"]
            ):
                raise Unavailable(
                    "Deployment block changed; the local chain may have been reset"
                )
        except Unavailable:
            raise
        except Exception as exc:
            raise Unavailable(
                "Blockchain unavailable or deployment configuration is invalid"
            ) from exc

    def finalized(self):
        return self.web3.eth.block_number - self.config["confirmations"] + 1

    def snapshot(self, reference, commitment=None):
        try:
            block = self.finalized()
            if block < self.meta["block_number"]:
                return {"result": "Verification Unavailable", "valid": False}
            value = self.contract.functions.getCredential(reference).call(
                block_identifier=block
            )
            digest, issuer, issued, expires, status = value
            authorized = (
                bool(
                    self.contract.functions.hasRole(
                        self.contract.functions.ISSUER_ROLE().call(), issuer
                    ).call(block_identifier=block)
                )
                if status
                else False
            )
            timestamp = self.web3.eth.get_block(block)["timestamp"]
            result = (
                "Not Found"
                if not status
                else "Revoked"
                if status == 3
                else "Suspended"
                if status == 2
                else "Expired"
                if expires <= timestamp
                else "Verification Unavailable"
                if not authorized
                else "Valid"
            )
            if commitment and hexstr(digest).lower() != commitment.lower() and status:
                result = "Not Found"
            return dict(
                result=result,
                valid=result == "Valid",
                status=["Not Issued", "Active", "Suspended", "Revoked"][status],
                commitment=hexstr(digest),
                issuer_address=issuer,
                issued_at=date(issued) if issued else None,
                expires_at=date(expires) if expires else None,
                block_number=block,
            )
        except Exception as exc:
            raise Unavailable("Blockchain verification is unavailable") from exc

    def signed(self, action, credential):
        if not self.config["key"]:
            raise Unavailable("Backend blockchain signer is not configured")
        account = self.web3.eth.account.from_key(self.config["key"])
        if account.address.lower() != self.meta["issuer_address"].lower():
            raise Unavailable("Configured signer does not match the deployment issuer")
        functions = self.contract.functions
        if action == "Issue":
            function = functions.issueCredential(
                credential.credential_reference,
                credential.credential_commitment,
                int(credential.expires_at.replace(tzinfo=timezone.utc).timestamp()),
            )
        else:
            function = getattr(
                functions,
                {
                    "Suspend": "suspendCredential",
                    "Reactivate": "reactivateCredential",
                    "Revoke": "revokeCredential",
                }[action],
            )(credential.credential_reference)
        try:
            tx = function.build_transaction(
                {
                    "from": account.address,
                    "nonce": self.web3.eth.get_transaction_count(
                        account.address, "pending"
                    ),
                    "chainId": self.config["chain_id"],
                }
            )
            signed = account.sign_transaction(tx)
            return hexstr(signed.hash), hexstr(signed.raw_transaction), tx["nonce"]
        except Exception as exc:
            raise Unavailable(
                "Transaction could not be prepared; check issuer permissions, balance and credential state"
            ) from exc
