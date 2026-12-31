"""Python integration facade only; this module does not create an HTTP service."""


def submit_alert(system, token, alert):
    return system.submit(system.auth.authenticate(token), alert)


def process_next(system, token):
    return system.tick(system.auth.authenticate(token))
