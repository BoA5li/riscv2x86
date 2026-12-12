"""Compare ordered modeled cache-line access patterns within each ISA.

Capture provenance, complete function boundaries and executed-edit evidence
belong to the observation adapter. This module compares validated streams
and deliberately does not issue formal layer results.
"""

from .l3_trace_support import identity

SIDES = ('source', 'target')
SCHEMA = 'riscv2x86.l3-function-cache-pattern-comparison.v1'


def line_stream(events, line_bytes):
    """Project relative object accesses to an ordered read/write line stream."""
    if type(line_bytes) is not int or not 1 <= line_bytes <= 65536 or line_bytes & (line_bytes - 1):
        raise ValueError('L3_FUNCTION_CACHE_INVALID_LINE_SIZE')
    out = []
    for event in events:
        if set(event) != {'object', 'offset', 'size', 'access'}:
            raise ValueError('L3_FUNCTION_CACHE_INVALID_ACCESS')
        name, offset, size, access = (event[k] for k in ('object', 'offset', 'size', 'access'))
        if (not isinstance(name, str) or not name or type(offset) is not int or offset < 0
                or type(size) is not int or not 1 <= size <= 65536 or access not in ('read', 'write')):
            raise ValueError('L3_FUNCTION_CACHE_INVALID_ACCESS')
        out.extend((name, line, access)
                   for line in range(offset // line_bytes, (offset + size - 1) // line_bytes + 1))
    return out


def compare(samples, *, line_bytes):
    """Compare at least two distinct inputs per platform at one fixed public setup.

    Each sample has a digest of its changed operands, a public setup identity
    (argument sizes, object layout and initial state), and normalized events.
    Object origins must be cache-line aligned in the declared model.
    """
    if set(samples) != set(SIDES) or set(line_bytes) != set(SIDES):
        raise ValueError('L3_FUNCTION_CACHE_PAIRED_PLATFORMS_REQUIRED')
    reports = {}
    for side in SIDES:
        rows = samples[side]
        if len(rows) < 2 or any(set(r) != {'operandIdentity', 'setupIdentity', 'events'} for r in rows):
            raise ValueError('L3_FUNCTION_CACHE_INVALID_SAMPLES')
        operands = [r['operandIdentity'] for r in rows]
        setups = {r['setupIdentity'] for r in rows}
        if (len(set(operands)) != len(rows) or not all(isinstance(x, str) and x for x in operands)
                or len(setups) != 1 or not all(isinstance(x, str) and x for x in setups)):
            raise ValueError('L3_FUNCTION_CACHE_INPUT_OR_SETUP_MISMATCH')
        streams = [line_stream(r['events'], line_bytes[side]) for r in rows]
        summaries = [{'operandIdentity': operand, 'lineAccessCount': len(stream),
                      'lineStreamIdentity': identity(stream)}
                     for operand, stream in zip(operands, streams)]
        if not any(streams):
            status = 'inconclusive_empty_boundary'
        elif any(value != streams[0] for value in streams[1:]):
            status = 'pattern_differs'
        else:
            status = 'pattern_matches'
        reports[side] = {'status': status, 'lineBytes': line_bytes[side],
                         'setupIdentity': next(iter(setups)), 'samples': summaries}
    if {r['operandIdentity'] for r in samples['source']} != {r['operandIdentity'] for r in samples['target']}:
        raise ValueError('L3_FUNCTION_CACHE_UNPAIRED_OPERANDS')
    return {'schemaVersion': SCHEMA, 'platformComparisons': reports,
            'comparisonScope': 'observed_inputs_within_each_platform',
            'formalValidationResult': False}
