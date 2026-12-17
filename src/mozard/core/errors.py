class MozardError(Exception):
    exit_code = 3


class ConfigurationError(MozardError):
    exit_code = 2


class ScopeViolationError(MozardError):
    exit_code = 2


class ConnectorError(MozardError):
    pass


class CapabilityNotSupportedError(ConnectorError):
    pass


class BudgetExhaustedError(MozardError):
    pass


class ResponseTooLargeError(ConnectorError):
    pass


class NotFoundError(MozardError):
    pass


class ConflictError(MozardError):
    pass


class AuthorizationError(MozardError):
    pass
