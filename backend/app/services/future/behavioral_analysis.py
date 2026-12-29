"""Reserved interface for a later phase."""

from typing import Protocol, Mapping


class BehavioralAnalyzer(Protocol):
    def evaluate(self, session_id: str) -> Mapping[str, object]: ...
