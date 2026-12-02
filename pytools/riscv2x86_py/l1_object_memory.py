"""Byte-addressed, contract-scoped public objects for original L1 machine proofs.

Contracts declare an entry domain; this checker proves accesses and final byte
relations under that domain. It does not infer caller legality, allocation or
lifetime from a declaration, a test case or a function name.
"""
import z3

SCHEMA = 'riscv2x86.l1-object-entry-contract.v1'
SCHEMA_V2 = 'riscv2x86.l1-object-entry-contract.v2'
SCHEMA_V3 = 'riscv2x86.l1-object-entry-contract.v3'
MAX_BYTES = 4096


def validate(contract, interface):
    from .l1_machine_relation import Unsupported
    if isinstance(contract,dict) and contract.get('schemaVersion') == SCHEMA_V3:
        if set(contract) != {'schemaVersion','objects','bindings','preconditions','regions'}:
            raise Unsupported('L1_REGION_CONTRACT_INVALID')
        if not isinstance(contract['objects'],list) or any(not isinstance(r,dict) or 'observable' in r for r in contract['objects']):
            raise Unsupported('L1_REGION_OBJECT_INVALID')
        normal = dict(contract, schemaVersion=SCHEMA_V2,
                      objects=[dict(r,observable=True) for r in contract['objects']])
        del normal['regions']
        return _validate_v2(normal,interface)
    if isinstance(contract, dict) and contract.get('schemaVersion') == SCHEMA_V2:
        return _validate_v2(contract, interface)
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


def _validate_v2(contract, interface):
    from .l1_machine_relation import Unsupported
    if (set(contract) != {'schemaVersion', 'objects', 'bindings', 'preconditions'}
            or not isinstance(contract['objects'], list) or len(contract['objects']) > 32
            or not isinstance(contract['bindings'], list)
            or not isinstance(contract['preconditions'], list) or len(contract['preconditions']) > 64):
        raise Unsupported('L1_OBJECT_V2_CONTRACT_INVALID')
    objects = {}
    for row in contract['objects']:
        fields = {'objectId', 'bytes', 'alignment', 'writable', 'initialized', 'observable'}
        if (not isinstance(row, dict) or not fields <= set(row) <= fields | {'initialBytes'}
                or not isinstance(row['objectId'], str) or not row['objectId'] or row['objectId'] in objects
                or type(row['alignment']) is not int or not 1 <= row['alignment'] <= 4096
                or row['alignment'] & (row['alignment'] - 1)
                or type(row['writable']) is not bool or type(row['observable']) is not bool
                or not (type(row['initialized']) is bool or isinstance(row['initialized'], list))):
            raise Unsupported('L1_OBJECT_V2_LAYOUT_INVALID')
        if 'initialBytes' in row and (row['initialized'] is not True
                or not isinstance(row['initialBytes'], list) or not 1 <= len(row['initialBytes']) <= MAX_BYTES
                or any(type(v) is not int or not 0 <= v < 256 for v in row['initialBytes'])):
            raise Unsupported('L1_OBJECT_INITIAL_BYTES_INVALID')
        objects[row['objectId']] = row
    bindings = {}
    for row in contract['bindings']:
        if (not isinstance(row, dict) or set(row) != {'parameterIndex', 'objectId', 'offsetBytes'}
                or type(row['parameterIndex']) is not int or row['parameterIndex'] in bindings
                or not 0 <= row['parameterIndex'] < len(interface['parameters'])
                or interface['parameters'][row['parameterIndex']]['kind'] != 'pointer'
                or row['objectId'] not in objects):
            raise Unsupported('L1_POINTER_OBJECT_BINDING_INVALID')
        bindings[row['parameterIndex']] = row
    if set(bindings) != {i for i,p in enumerate(interface['parameters']) if p['kind'] == 'pointer'}:
        raise Unsupported('L1_ALL_POINTER_OBJECT_BINDINGS_REQUIRED')
    if {r['objectId'] for r in bindings.values()} != set(objects):
        raise Unsupported('L1_UNBOUND_PUBLIC_OBJECT_UNSUPPORTED')
    return objects, bindings


class Memory:
    def __init__(self, contract, interface, side, entry_sp, caller_end, arguments, feasible):
        from .l1_machine_relation import Unsupported
        from .l1_contract_expressions import expression
        self.objects, self.bindings = validate(contract, interface)
        self.v2 = contract['schemaVersion'] in (SCHEMA_V2,SCHEMA_V3)
        def math(value):
            result = z3.IntVal(value) if type(value) is int else expression(value, arguments, interface)
            if not z3.is_int(result): raise Unsupported('L1_ENTRY_SIZE_INTEGER_REQUIRED')
            return z3.simplify(result)
        predicates = [expression(p, arguments, interface) for p in contract.get('preconditions', [])]
        if any(not z3.is_bool(p) for p in predicates):
            raise Unsupported('L1_ENTRY_PREDICATE_REQUIRED')
        domain = z3.And(*predicates)
        if not feasible(domain): raise Unsupported('L1_ENTRY_CONTRACT_UNSATISFIABLE')
        self.sizes = {name: math(row['bytes']) for name, row in self.objects.items()}
        sizes = list(self.sizes.values())
        legal = z3.And(*(z3.And(n > 0, n <= MAX_BYTES) for n in sizes), sum(sizes) <= MAX_BYTES)
        if feasible(z3.And(domain, z3.Not(legal))):
            # Never silently restrict an unbounded domain to our resource limit.
            raise Unsupported('L1_OBJECT_SIZE_BOUND_NOT_PROVED')
        self.offsets = {i: math(row['offsetBytes']) for i,row in self.bindings.items()}
        for i,row in self.bindings.items():
            if feasible(z3.And(domain, z3.Not(z3.And(self.offsets[i] >= 0,
                    self.offsets[i] < self.sizes[row['objectId']])))):
                raise Unsupported('L1_POINTER_OBJECT_OFFSET_UNPROVED')
        self.regions = None
        if contract['schemaVersion'] == SCHEMA_V3:
            rows=contract['regions']
            if not isinstance(rows,list) or len(rows)>128:
                raise Unsupported('L1_REGION_BUDGET_OR_LAYOUT_INVALID')
            self.regions={name:[] for name in self.objects}
            for row in rows:
                if (not isinstance(row,dict) or set(row)!={'objectId','offsetBytes','bytes','mode'}
                        or row['objectId'] not in self.objects or row['mode'] not in ('output','preserve','scratch')):
                    raise Unsupported('L1_REGION_LAYOUT_INVALID')
                name=row['objectId'];offset,length=math(row['offsetBytes']),math(row['bytes'])
                legal=z3.And(offset>=0,length>0,offset+length<=self.sizes[name])
                if feasible(z3.And(domain,z3.Not(legal))):
                    raise Unsupported('L1_REGION_EXTENT_UNPROVED')
                self.regions[name].append((row['mode'],offset,length))
            for name,rows in self.regions.items():
                index=z3.BitVec('region-layout:'+name,64)
                masks=[self._range(index,o,n) for _,o,n in rows]
                if feasible(z3.And(domain,self.contains(name,index),z3.Not(z3.Or(*masks)))):
                    raise Unsupported('L1_REGION_COVERAGE_REQUIRED')
                for i,a in enumerate(masks):
                    for b in masks[i+1:]:
                        if feasible(z3.And(domain,a,b)):
                            raise Unsupported('L1_REGION_OVERLAP')
        self.bases = {name: z3.BitVec(side + ':object-base:' + name, 64) for name in self.objects}
        self.initial = {}; self.initialized = {}
        for name,row in self.objects.items():
            index = z3.BitVec('object-index:' + name,64); number = z3.BV2Int(index)
            init = row['initialized']
            if type(init) is bool:
                mask = z3.BoolVal(init)
            else:
                ranges = []
                if len(init) > 64: raise Unsupported('L1_INITIALIZATION_RANGE_BUDGET')
                for span in init:
                    if not isinstance(span,dict) or set(span) != {'offsetBytes','bytes'}:
                        raise Unsupported('L1_INITIALIZATION_RANGE_INVALID')
                    offset,length = math(span['offsetBytes']), math(span['bytes'])
                    valid = z3.And(offset >= 0,length >= 0,offset+length <= self.sizes[name])
                    if feasible(z3.And(domain,z3.Not(valid))):
                        raise Unsupported('L1_INITIALIZATION_RANGE_UNPROVED')
                    ranges.append(z3.And(number >= offset, number < offset+length))
                mask = z3.Or(*ranges)
            self.initialized[name] = z3.Lambda(index,mask)
            shared = z3.Array('logical-object:' + name,z3.BitVecSort(64),z3.BitVecSort(8))
            private = z3.Array(side + ':uninitialized:' + name,z3.BitVecSort(64),z3.BitVecSort(8))
            self.initial[name] = z3.Lambda(index,z3.If(mask,z3.Select(shared,index),z3.Select(private,index)))
            if 'initialBytes' in row:
                if feasible(z3.And(domain,self.sizes[name] != len(row['initialBytes']))):
                    raise Unsupported('L1_INITIAL_BYTES_EXTENT_MISMATCH')
                array = z3.K(z3.BitVecSort(64),z3.BitVecVal(0,8))
                for i,byte in enumerate(row['initialBytes']): array = z3.Store(array,i,byte)
                self.initial[name] = array
        clauses = [domain]
        for name,row in self.objects.items():
            base = self.bases[name]; size = self.sizes[name]; end = base + z3.Int2BV(size,64)
            clauses += [base != 0,(z3.ULT(base, z3.BitVecVal(2**64-size.as_long(),64)) if z3.is_int_value(size) else z3.BV2Int(base)+size < 2**64),(base & (row['alignment']-1)) == 0,
                        z3.Or(z3.ULE(end,entry_sp-MAX_BYTES),z3.UGE(base,entry_sp+caller_end))]
        names = sorted(self.objects)
        for i,a in enumerate(names):
            for b in names[i+1:]:
                clauses.append(z3.Or(z3.ULE(self.bases[a]+z3.Int2BV(self.sizes[a],64),self.bases[b]),
                                     z3.ULE(self.bases[b]+z3.Int2BV(self.sizes[b],64),self.bases[a])))
        clauses += [z3.UGE(entry_sp,MAX_BYTES),z3.ULE(entry_sp,(1<<64)-1-caller_end)]
        self.assumptions = z3.And(*clauses)

    @staticmethod
    def _range(index,offset,length):
        if z3.is_int_value(offset) and z3.is_int_value(length):
            return z3.And(z3.UGE(index,offset.as_long()),z3.ULT(index,offset.as_long()+length.as_long()))
        number=z3.BV2Int(index)
        return z3.And(number>=offset,number<offset+length)

    def observed(self,name,index):
        if self.regions is None:
            return self.contains(name,index) if self.objects[name].get('observable',True) else z3.BoolVal(False)
        return z3.Or(*(self._range(index,o,n) for mode,o,n in self.regions[name] if mode!='scratch'))

    def preserved(self,name,index):
        return z3.BoolVal(False) if self.regions is None else z3.Or(*(
            self._range(index,o,n) for mode,o,n in self.regions[name] if mode=='preserve'))

    def preservation_counterexample(self,public,condition,feasible):
        if self.regions is None:return False
        for name in self.objects:
            index=z3.BitVec('preserve-byte:'+name,64)
            if feasible(z3.And(condition,self.preserved(name,index),
                    z3.Select(public[name],index)!=z3.Select(self.initial[name],index))):
                return True
        return False

    def contains(self,name,offset,width=1):
        # Concrete extents are mathematical constants, not wrapping additions.
        # Reject an extent smaller than the access BEFORE unsigned subtraction.
        size = self.sizes[name]
        if z3.is_int_value(size):
            n = size.as_long()
            return z3.BoolVal(False) if n < width else z3.ULE(offset,n-width)
        return z3.BV2Int(offset)+width <= size

    def argument(self,index):
        row = self.bindings[index]
        return self.bases[row['objectId']] + z3.Int2BV(self.offsets[index],64)

    def access(self,address,width,condition,feasible,*,write=False):
        from .l1_machine_relation import Unsupported
        if width not in (1,2,4,8): raise Unsupported('L1_PUBLIC_OBJECT_ACCESS_WIDTH_UNSUPPORTED')
        matches = []
        for name,row in self.objects.items():
            offset = address-self.bases[name]
            valid = self.contains(name,offset,width)
            if feasible(z3.And(condition,valid)):
                if feasible(z3.And(condition,z3.Not(valid))):
                    raise Unsupported('L1_PUBLIC_OBJECT_BOUNDS_OR_SELECTION_UNPROVED')
                matches.append((name,offset))
        if len(matches) != 1: raise Unsupported('L1_PUBLIC_OBJECT_BOUNDS_OR_SELECTION_UNPROVED')
        name,offset = matches[0]
        if write and not self.objects[name]['writable']:
            raise Unsupported('L1_PUBLIC_OBJECT_WRITE_PERMISSION_REQUIRED')
        if feasible(z3.And(condition,(address & (width-1)) != 0)):
            raise Unsupported('L1_PUBLIC_OBJECT_ACCESS_ALIGNMENT_UNPROVED')
        return name,offset

    def initialized_access(self, initialized, name, offset, width, condition, feasible):
        from .l1_machine_relation import Unsupported
        if feasible(z3.And(condition,z3.Not(z3.And(*(z3.Select(initialized[name],offset+i) for i in range(width)))))):
            raise Unsupported('L1_PUBLIC_OBJECT_READ_BEFORE_INITIALIZATION')

    def initialized_exit(self, initialized, condition, feasible):
        from .l1_machine_relation import Unsupported
        for name,row in self.objects.items():
            if row.get('observable',True):
                index = z3.BitVec('exit-initialized:' + name,64)
                if feasible(z3.And(condition,self.observed(name,index),z3.Not(z3.Select(initialized[name],index)))):
                    raise Unsupported('L1_OBSERVABLE_OBJECT_INITIALIZATION_UNPROVED')
