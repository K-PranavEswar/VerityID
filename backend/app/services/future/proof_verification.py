"""Reserved interface for a later phase."""

from typing import Protocol, Mapping


class ProofVerifier(Protocol):
    def verify(self, proof: bytes, public_inputs: Mapping[str, str]) -> bool: ...
