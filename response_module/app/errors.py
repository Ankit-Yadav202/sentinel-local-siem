"""Errors safe to display to the terminal caller."""


class SIEMError(Exception):
    """Base application error."""


class ValidationError(SIEMError):
    pass


class AuthorizationError(SIEMError):
    pass


class ConflictError(SIEMError):
    pass


class AdapterError(SIEMError):
    pass


class UnavailableError(SIEMError):
    pass
