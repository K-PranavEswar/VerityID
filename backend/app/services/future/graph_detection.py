"""Reserved interface for a later phase."""

from typing import Protocol, Mapping


class GraphIdentityDetector(Protocol):
    def analyze(self, user_id: str) -> Mapping[str, object]: ...
