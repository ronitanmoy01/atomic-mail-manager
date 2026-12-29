"""Domain errors surfaced to the UI as readable messages."""


class AmmError(Exception):
    """Base class for user-facing errors."""


class ValidationError(AmmError):
    pass


class NotFoundError(AmmError):
    pass


class DuplicateAccountError(AmmError):
    def __init__(self, email: str) -> None:
        super().__init__(f"An account for {email} already exists.")
        self.email = email


class BrowserError(AmmError):
    pass
