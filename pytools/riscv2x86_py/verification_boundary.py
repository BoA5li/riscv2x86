"""Read-only verifier-source boundaries, separate from pure result memoization.

Only checker entry points enter these boundaries. There is no artifact/result
validity cache. The complete package tree is freshly captured at both ends;
changing sources, directory membership or loaded module origins rejects. Child
checks share that single source identity while their artifact checks consume owned input bytes;
all captured paths and bytes are freshly rechecked at exit. External commands are forbidden inside a boundary.
"""
from contextvars import ContextVar
from functools import wraps
from copy import deepcopy

_ACTIVE = ContextVar('original_readonly_verifier_boundary', default=None)


def active_manifest():
    value = _ACTIVE.get()
    return deepcopy(value) if value is not None else None


def prohibit_commands():
    if _ACTIVE.get() is not None:
        raise ValueError('VERIFICATION_READONLY_BOUNDARY_EXTERNAL_COMMAND_FORBIDDEN')


def readonly_check(function):
    @wraps(function)
    def checked(*args, **kwargs):
        if _ACTIVE.get() is not None:
            return function(*args, **kwargs)
        from . import native_verifier_manifest as verifier
        from .verification_session import span
        with span('verification.boundary'):
            before = verifier._fresh_current()
            token = _ACTIVE.set(before)
            try:
                from .verification_inputs import input_boundary
                with input_boundary():
                    value = function(*args, **kwargs)
            finally:
                _ACTIVE.reset(token)
                verifier.compare(before, verifier._fresh_current())
            return value
    return checked
