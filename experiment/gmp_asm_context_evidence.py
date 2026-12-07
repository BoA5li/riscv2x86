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


def shape(value, path=()):
    if isinstance(value, list):
        return [shape(item, (*path, i)) for i, item in enumerate(value)]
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
            elif name.endswith(('DeclId', 'LabelId', 'ContextId')):
                # These require a separately verified cross-AST declaration relation.
                raise ShapeError('ASM_CONTEXT_ID_UNSUPPORTED', (*path, name))
            else:
                result[name] = shape(item, (*path, name))
        return result
    if isinstance(value, str) and re.fullmatch(r'(?:0x[0-9a-fA-F]+|node:[0-9]+)', value):
        # A value with ambiguous pointer syntax requires its own projection.
        raise ShapeError('ASM_CONTEXT_REFERENCE_SPELLING_UNSUPPORTED', path)
    return value


def context_components(ast, paths):
    nodes = {tuple(path): (node, owner) for node, path, owner in _nodes(ast)}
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
                projected[name] = shape(value, base)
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
