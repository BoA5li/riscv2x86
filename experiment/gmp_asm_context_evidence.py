"""Compiler AST evidence for asm instances sharing a single macro position."""
import re

from riscv2x86_py.compiler_asm_activation import derive
from riscv2x86_py.compiler_native_instance_binding import _nodes
from riscv2x86_py.project_build_records import identity

# Keep semantic AST information while dropping physical locations and pointer IDs.
_GEOMETRY = {'id', 'loc', 'range', 'typeAliasDeclId', 'previousDecl'}
_REFERENCE_KINDS = {'ParmVarDecl', 'VarDecl', 'FunctionDecl', 'EnumConstantDecl'}


class ShapeError(ValueError):
    def __init__(self, reason, path, detail=None):
        super().__init__(reason)
        self.diagnostic = {'reason': reason, 'path': list(path), 'detail': detail}


def shape(value, path=(), *, members=None):
    if isinstance(value, list):
        return [shape(item, (*path, i), members=members) for i, item in enumerate(value)]
    if isinstance(value, dict):
        if 'referencedDecl' in value:
            ref = value['referencedDecl']
            if ref.get('kind') not in _REFERENCE_KINDS or not ref.get('name') or not ref.get('type'):
                raise ShapeError('ASM_CONTEXT_REFERENCE_UNSUPPORTED', (*path, 'referencedDecl'),
                                 {'kind': ref.get('kind'), 'name': ref.get('name'),
                                  'typePresent': bool(ref.get('type'))})
        result = {}
        for name, item in value.items():
            if name in _GEOMETRY:
                continue
            if name == 'type' and isinstance(item, dict):
                result[name] = item.get('desugaredQualType') or item.get('qualType')
                if not result[name]:
                    raise ShapeError('ASM_CONTEXT_TYPE_REQUIRED', (*path, name))
            elif name == 'referencedMemberDecl' and members is not None:
                member = members.get(item) if isinstance(item, str) else None
                if value.get('kind') != 'MemberExpr' or member is None or member['fieldName'] != value.get('name'):
                    raise ShapeError('ASM_CONTEXT_MEMBER_DECL_UNRESOLVED', (*path, name),
                                     {'name': value.get('name')})
                result[name] = member
            elif name.endswith(('DeclId', 'LabelId', 'ContextId')):
                # These require a separately verified cross-AST declaration relation.
                raise ShapeError('ASM_CONTEXT_ID_UNSUPPORTED', (*path, name))
            else:
                result[name] = shape(item, (*path, name), members=members)
        return result
    if isinstance(value, str) and re.fullmatch(r'(?:0x[0-9a-fA-F]+|node:[0-9]+)', value):
        # A value with ambiguous pointer syntax requires its own projection.
        raise ShapeError('ASM_CONTEXT_REFERENCE_SPELLING_UNSUPPORTED', path)
    return value


def member_declarations(ast_nodes):
    """Cross-AST keys for fields in uniquely identified complete records."""
    aliases = {}
    alias_owners = {}
    records = {}
    for node, _ in ast_nodes.values():
        if node.get('kind') == 'RecordDecl' and node.get('completeDefinition') is True:
            records[node.get('id')] = node
        if node.get('kind') != 'TypedefDecl' or not node.get('name'):
            continue
        for type_node, _, _ in _nodes(node):
            tag = type_node.get('ownedTagDecl')
            if isinstance(tag, dict) and tag.get('kind') == 'RecordDecl' and tag.get('id'):
                aliases.setdefault(tag['id'], set()).add(node['name'])
                alias_owners.setdefault(node['name'], set()).add(tag['id'])
    by_name = {}
    for record_id, node in records.items():
        if node.get('name'):
            owner = ('tag', node['name'])
        else:
            names = tuple(sorted(name for name in aliases.get(record_id, ())
                                 if alias_owners[name] == {record_id}))
            if not names:
                continue
            owner = ('typedef', *names)
        by_name.setdefault((node.get('tagUsed'), owner), []).append(node)
    result = {}
    for (tag, owner), nodes in by_name.items():
        if tag not in ('struct', 'union') or len(nodes) != 1:
            continue
        record = nodes[0]
        # Field order, bit-field widths and record/field attributes enter the
        # record contract. Unsupported nested declaration data stays unresolved.
        fields = [node for node in record.get('inner', []) if node.get('kind') == 'FieldDecl']
        try:
            record_contract = identity(shape(record))
        except ShapeError:
            continue
        for index, field in enumerate(fields):
            if not field.get('id') or not field.get('name') or not field.get('type'):
                continue
            result[field['id']] = {'tag': tag, 'recordOwner': list(owner),
                                   'recordIdentity': record_contract, 'fieldIndex': index,
                                   'fieldName': field['name'],
                                   'fieldType': field['type'].get('desugaredQualType') or field['type'].get('qualType')}
    return result


def context_components(ast, paths):
    nodes = {tuple(path): (node, owner) for node, path, owner in _nodes(ast)}
    members = member_declarations(nodes)
    for path in paths:
        node, owner = nodes.get(path, ({}, None))
        if node.get('kind') != 'GCCAsmStmt' or owner is None or not node.get('inner'):
            yield path, {}, [{'reason': 'ASM_CONTEXT_OPERAND_OR_OWNER_REQUIRED',
                              'path': list(path), 'nodeKind': node.get('kind')}]
            continue
        for depth in range(len(path) - 1, len(owner), -1):
            compound, _ = nodes[path[:depth]]
            if compound.get('kind') == 'CompoundStmt':
                break
        else:
            yield path, {}, [{'reason': 'ASM_CONTEXT_COMPOUND_REQUIRED', 'path': list(path)}]
            continue
        projected = {}
        errors = []
        for name, value, base in (('operands', node['inner'], (*path, 'inner')),
                                  ('compound', compound, path[:depth])):
            try:
                projected[name] = shape(value, base, members=members)
            except ShapeError as exc:
                errors.append({'component': name, **exc.diagnostic})
        yield path, projected, errors


def fingerprints(ast, paths):
    return {path: (identity(parts['operands']), identity(parts['compound']))
            for path, parts, errors in context_components(ast, paths) if not errors}


def checked_original_paths(ast, recorded, context, dependency_manifest, rows):
    current = derive(ast, context=context,
                     dependency_identity=dependency_manifest['dependencyIdentity'],
                     compiler_digest=dependency_manifest['compilerDigest'], target=recorded['target'])
    if current != recorded:
        raise ValueError('EXPANSION_CONTEXT_ACTIVATION_REPLAY_MISMATCH')
    wanted = {row['occurrenceIdentity'] for row in rows
              if row['mappingStatus'] == 'ambiguous_position_match'}
    paths = {tuple(row['astPath']): row['activationIdentity'] for row in current['instances']
             if row['activationIdentity'] in wanted}
    if set(paths.values()) != wanted:
        raise ValueError('EXPANSION_CONTEXT_OCCURRENCE_MISMATCH')
    return paths


def checked_original_fingerprints(ast, recorded, context, dependency_manifest, rows):
    paths = checked_original_paths(ast, recorded, context, dependency_manifest, rows)
    return {paths[path]: signature for path, signature in fingerprints(ast, paths).items()}


def derived_fingerprints(ast, derived, rows):
    wanted = {key for row in rows if row['mappingStatus'] == 'ambiguous_position_match'
              for key in row['candidateBindingIdentities']}
    paths = {tuple(row['astPath']): row['instanceBindingIdentity'] for row in derived
             if row['instanceBindingIdentity'] in wanted}
    return {paths[path]: signature for path, signature in fingerprints(ast, paths).items()}


def outer_control_components(ast, paths):
    """Describe enclosing C conditions and selected branches for diagnostics."""
    nodes = {tuple(path): (node, owner) for node, path, owner in _nodes(ast)}
    members = member_declarations(nodes)
    for path in paths:
        _, owner = nodes.get(path, ({}, None))
        frames, problems = [], []
        for depth in range(len(owner or ()), len(path)):
            parent, _ = nodes[path[:depth]]
            children = parent.get('inner', [])
            kind = parent.get('kind')
            branch = path[depth]
            roles = None
            if kind == 'IfStmt' and not parent.get('hasInit') and not parent.get('hasVar'):
                if len(children) == 2:
                    roles = ('condition', 'then')
                elif len(children) == 3 and parent.get('hasElse') is True:
                    roles = ('condition', 'then', 'else')
            elif kind == 'WhileStmt' and not parent.get('hasVar') and len(children) == 2:
                roles = ('condition', 'body')
            elif kind == 'DoStmt' and len(children) == 2:
                roles = ('body', 'condition')
            elif kind == 'ForStmt' and len(children) == 5:
                roles = ('initializer', 'conditionVariable', 'condition', 'increment', 'body')
            if roles is None:
                if kind in ('IfStmt', 'WhileStmt', 'DoStmt', 'ForStmt', 'SwitchStmt',
                            'CaseStmt', 'DefaultStmt', 'ConditionalOperator', 'BinaryConditionalOperator'):
                    problems.append({'kind': kind, 'path': list(path[:depth]),
                                     'reason': 'OUTER_CONTROL_SHAPE_UNSUPPORTED'})
                continue
            frame = {'kind': kind, 'role': roles[branch]}
            for index, role in enumerate(roles):
                if role not in ('condition', 'initializer', 'conditionVariable', 'increment') or not children[index]:
                    continue
                try:
                    frame[role] = shape(children[index], (*path[:depth], 'inner', index), members=members)
                except ShapeError as exc:
                    problems.append({'kind': kind, **exc.diagnostic})
            frames.append(frame)
        yield path, {'frames': frames, 'problems': problems}
