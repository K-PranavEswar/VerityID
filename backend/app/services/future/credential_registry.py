"""Reserved interface for a later phase."""

from typing import Protocol, Mapping


class CredentialRegistry(Protocol):
    def lookup(self, credential_reference: str) -> Mapping[str, object] | None: ...
