"""Reserved interface for a later phase."""

from typing import Protocol, Sequence


class AdaptiveAuthenticator(Protocol):
    def required_challenges(self, user_id: str, session_id: str) -> Sequence[str]: ...
