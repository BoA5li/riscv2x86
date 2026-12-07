"""Owned input bytes for ONE read-only check; never a validity/approval cache.

First access captures bytes and resolution. Exit freshly checks every captured
path, even paths whose bytes were too large to retain. No compiler/runner may
execute inside this boundary. Each public check starts a new input snapshot.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import hashlib
import json
from pathlib import Path
import os
from .verification_session import ContentBytes, span, input_snapshot_budget

_ACTIVE = ContextVar('original_readonly_input_snapshot', default=None)
MAX_RETAINED_BYTES = 64 * 1024 * 1024


class Inputs:
    def __init__(self):
        self.rows = {}
        self.nodes = {}
        self.node_bytes = 0
        self.retained = 0
        self.budget = input_snapshot_budget(MAX_RETAINED_BYTES)

    def capture(self, path):
        from .project_compile_context import _fresh_read_content
        path = Path(os.path.abspath(path))
        key = str(path)
        previous = self.rows.get(key)
        if previous is not None and previous[2] is not None:
            with span('verification.input-byte-reuse'):
                return previous[0], previous[2]
        resolved = str(path.resolve(strict=True))
        content = ContentBytes(_fresh_read_content(path))
        if str(path.resolve(strict=True)) != resolved:
            raise ValueError('VERIFICATION_INPUT_RESOLUTION_CHANGED:' + key)
        if previous is not None and (previous[0] != resolved or previous[1] != content.digest):
            raise ValueError('VERIFICATION_INPUT_CONTENT_CHANGED:' + key)
        keep = len(content.raw) + self.retained <= self.budget
        if keep: self.retained += len(content.raw)
        self.rows[key] = (resolved,content.digest,content if keep else None)
        return resolved,content

    def finish(self):
        from .project_compile_context import _fresh_read_content
        with span('verification.input-exit-check'):
            for name,(resolved,digest,_) in self.rows.items():
                path=Path(name)
                if str(path.resolve(strict=True)) != resolved:
                    raise ValueError('VERIFICATION_INPUT_RESOLUTION_CHANGED:' + name)
                content=ContentBytes(_fresh_read_content(path))
                if content.digest != digest or str(path.resolve(strict=True)) != resolved:
                    raise ValueError('VERIFICATION_INPUT_CONTENT_CHANGED:' + name)


def captured(path):
    state=_ACTIVE.get()
    return None if state is None else state.capture(path)


@contextmanager
def input_boundary():
    active = _ACTIVE.get()
    if active is not None:
        yield active
        return
    state=Inputs();token=_ACTIVE.set(state)
    try:
        try: yield state
        finally: state.finish()
    finally:
        _ACTIVE.reset(token)


def _owned_copy(value):
    from .verification_session import ReadOnlyDict, ReadOnlyList
    # Already-owned immutable derivations are safe to share. Do not deepcopy
    # the entire canonical AST for a small outer result dictionary.
    if isinstance(value,(ReadOnlyDict,ReadOnlyList)):return value
    if isinstance(value,dict):return {k:_owned_copy(v) for k,v in value.items()}
    if isinstance(value,list):return [_owned_copy(v) for v in value]
    if isinstance(value,tuple):return tuple(_owned_copy(v) for v in value)
    return value


def input_node(namespace):
    """Deduplicate an audited byte-input leaf ONLY in one read-only boundary.

    No file validity survives that boundary: first evaluation consumes owned
    bytes, all its captured paths are re-read at exit, and each independent
    check starts empty. Commands are prohibited by verification_boundary.
    Only JSON receipt -> byte-derived result leaves may use this decorator;
    it is not a generic cache for tool/directory/approval checks.
    """
    def decorate(function):
        @wraps(function)
        def run(*args,**kwargs):
            state=_ACTIVE.get()
            if kwargs.get('readonly') is not True:
                return function(*args,**kwargs)
            if state is None or not state.budget:
                return _owned_copy(function(*args,**kwargs))
            try:
                raw=json.dumps([args,kwargs,dict(os.environ),os.getcwd()],
                    sort_keys=True,separators=(',',':'),allow_nan=False).encode()
            except (TypeError,ValueError):return function(*args,**kwargs)
            key=(namespace,id(function),hashlib.sha256(raw).digest())
            from .verification_session import record_input_node, _size
            if key in state.nodes:
                record_input_node(namespace,'hits')
                with span('verification.input-node-reuse.'+namespace):
                    return _owned_copy(state.nodes[key])
            record_input_node(namespace,'misses')
            value=function(*args,**kwargs) # A failure is never retained.
            stored=_owned_copy(value);size=_size(stored)
            if state.node_bytes+size<=state.budget:
                state.nodes[key]=stored;state.node_bytes+=size
            else:record_input_node(namespace,'budgetSkips')
            return _owned_copy(stored)
        return run
    return decorate
