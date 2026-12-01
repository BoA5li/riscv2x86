"""Byte-addressed, contract-scoped public objects for original L1 machine proofs.

Contracts declare an entry domain; this checker proves accesses and final byte
relations under that domain. It does not infer caller legality, allocation or
lifetime from a declaration, a test case or a function name.
"""
import z3

SCHEMA = 'riscv2x86.l1-object-entry-contract.v1'
MAX_BYTES = 4096


def validate(contract, interface):
    from .l1_machine_relation import Unsupported
    if (not isinstance(contract, dict) or set(contract) != {'schemaVersion', 'objects', 'bindings'}
            or contract['schemaVersion'] != SCHEMA
            or not isinstance(contract['objects'], list) or not 1 <= len(contract['objects']) <= 32
            or not isinstance(contract['bindings'], list)):
        raise Unsupported('L1_TYPED_OBJECT_ENTRY_CONTRACT_REQUIRED')
    objects = {}
    for row in contract['objects']:
        if (not isinstance(row, dict) or set(row) != {'objectId', 'bytes', 'alignment', 'writable', 'initialized'}
                or not isinstance(row['objectId'], str) or not row['objectId'] or row['objectId'] in objects
                or type(row['bytes']) is not int or not 1 <= row['bytes'] <= MAX_BYTES
                or type(row['alignment']) is not int or not 1 <= row['alignment'] <= 4096
                or row['alignment'] & (row['alignment'] - 1)
                or type(row['writable']) is not bool or row['initialized'] is not True):
            raise Unsupported('L1_OBJECT_LAYOUT_OR_INITIALIZATION_CONTRACT_UNSUPPORTED')
        objects[row['objectId']] = row
    if sum(row['bytes'] for row in objects.values()) > MAX_BYTES:
        raise Unsupported('L1_OBJECT_BYTE_BUDGET_EXCEEDED')
    bindings = {}
    for row in contract['bindings']:
        if (not isinstance(row, dict) or set(row) != {'parameterIndex', 'objectId', 'offsetBytes'}
                or type(row['parameterIndex']) is not int or row['parameterIndex'] in bindings
                or not 0 <= row['parameterIndex'] < len(interface['parameters'])
                or interface['parameters'][row['parameterIndex']]['kind'] != 'pointer'
                or row['objectId'] not in objects or type(row['offsetBytes']) is not int
                or not 0 <= row['offsetBytes'] < objects[row['objectId']]['bytes']):
            raise Unsupported('L1_POINTER_OBJECT_BINDING_INVALID')
        bindings[row['parameterIndex']] = row
    if set(bindings) != {i for i, p in enumerate(interface['parameters']) if p['kind'] == 'pointer'}:
        raise Unsupported('L1_ALL_POINTER_OBJECT_BINDINGS_REQUIRED')
    if {r['objectId'] for r in bindings.values()} != set(objects):
        raise Unsupported('L1_UNBOUND_PUBLIC_OBJECT_UNSUPPORTED')
    return objects, bindings


class Memory:
    def __init__(self, contract, interface, side, entry_sp, caller_end):
        self.objects, self.bindings = validate(contract, interface)
        self.bases = {name: z3.BitVec(side + ':object-base:' + name, 64) for name in self.objects}
        self.initial = {name: z3.Array('logical-object:' + name, z3.BitVecSort(64), z3.BitVecSort(8))
                        for name in self.objects}
        clauses = []
        # Explicit live-object/nonoverlap/private-stack entry assumptions.
        # Bases are independent across ISAs; equal logical contents do not
        # mean equal physical pointer representations.
        for name, row in self.objects.items():
            base = self.bases[name]; end = base + row['bytes']
            clauses += [base != 0, z3.ULT(base, end), (base & (row['alignment'] - 1)) == 0,
                        z3.Or(z3.ULE(end, entry_sp - MAX_BYTES), z3.UGE(base, entry_sp + caller_end))]
        names = sorted(self.objects)
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                clauses.append(z3.Or(z3.ULE(self.bases[a] + self.objects[a]['bytes'], self.bases[b]),
                                     z3.ULE(self.bases[b] + self.objects[b]['bytes'], self.bases[a])))
        clauses += [z3.UGE(entry_sp, MAX_BYTES), z3.ULE(entry_sp, (1 << 64) - 1 - caller_end)]
        self.assumptions = z3.And(*clauses)

    def argument(self, index):
        row = self.bindings[index]
        return self.bases[row['objectId']] + row['offsetBytes']

    def access(self, address, width, condition, feasible, *, write=False):
        from .l1_machine_relation import Unsupported
        if width not in (1, 2, 4, 8):
            raise Unsupported('L1_PUBLIC_OBJECT_ACCESS_WIDTH_UNSUPPORTED')
        matches = []
        for name, row in self.objects.items():
            offset = address - self.bases[name]
            valid = z3.ULE(offset, row['bytes'] - width) if width <= row['bytes'] else z3.BoolVal(False)
            if feasible(z3.And(condition, valid)):
                if feasible(z3.And(condition, z3.Not(valid))):
                    raise Unsupported('L1_PUBLIC_OBJECT_BOUNDS_OR_SELECTION_UNPROVED')
                matches.append((name, offset))
        if len(matches) != 1:
            raise Unsupported('L1_PUBLIC_OBJECT_BOUNDS_OR_SELECTION_UNPROVED')
        name, offset = matches[0]
        if write and not self.objects[name]['writable']:
            raise Unsupported('L1_PUBLIC_OBJECT_WRITE_PERMISSION_REQUIRED')
        if feasible(z3.And(condition, (address & (width - 1)) != 0)):
            raise Unsupported('L1_PUBLIC_OBJECT_ACCESS_ALIGNMENT_UNPROVED')
        return name, offset
