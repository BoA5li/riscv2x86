"""Static evidence for the registered compiler-managed scalar frame."""
from .l2_static_contract import require

SCALAR = "virtual-private-frame.c.scalar-v1"


def applies(approval):
    return (approval.get("replacementKind") == "virtual_private_frame"
            or approval.get("rendererSemanticContractId") == SCALAR
            or approval.get("planId") == SCALAR)


def _layout(frame, offset):
    return dict(size=frame.frame_size_bytes, alignment=frame.required_alignment_bytes,
                accesses=[dict(block=a.source_block_address, operation=a.source_operation_index,
                               offset=getattr(a, offset), width=a.width_bits, kind=a.access.value,
                               operand=a.value_operand_index, signed=a.signed_load)
                          for a in frame.accesses])


def capture(frame, target, recipe):
    from .phase6f_renderer import VirtualPrivateFrameRecipe
    private = frame.virtual_private_frame
    require(private is not None and frame.virtual_private_frame_eligible
            and frame.scalar_effects_closed and frame.net_stack_delta_bytes == 0
            and private.complete and private.initialization_complete and private.overlap_complete
            and private.layout_complete and private.no_address_escape_proven
            and private.no_real_stack_identity_required and len(private.accesses) == 2
            and all(a.complete for a in private.accesses)
            and private.accesses[1].definitely_initialized_before_read, "frame-source")
    require(target.scalar_effects_closed and target.uses_compiler_managed_storage
            and target.forbids_explicit_host_stack_pointer_mutation
            and target.forbids_frame_address_builtin and target.requires_layout_proof
            and target.requires_bounds_proof and target.requires_initialization_proof
            and target.requires_no_escape_proof, "frame-storage")
    require(recipe == VirtualPrivateFrameRecipe(
        SCALAR, target.frame_size_bytes, target.required_alignment_bytes,
        required_header="", bound_scalar_storage=True), "frame-recipe")
    evidence = dict(source=_layout(private, "virtual_offset_bytes"),
                    target=_layout(target, "byte_offset"))
    _slot(evidence)
    return evidence


def _slot(evidence):
    require(isinstance(evidence, dict) and isinstance(evidence.get("source"), dict)
            and evidence["source"] == evidence.get("target"), "frame-layout")
    layout = evidence["source"]
    size, alignment = layout["size"], layout["alignment"]
    require(type(size) is int and 0 < size <= 2048 and size % 16 == 0
            and type(alignment) is int and alignment > 0 and not alignment & (alignment - 1)
            and len(layout["accesses"]) == 2, "frame-bounds")
    store, load = layout["accesses"]
    offset, width = store["offset"], store["width"]
    require(store["kind"] == "store" and load["kind"] == "load"
            and store["block"] == load["block"]
            and 0 <= store["operation"] < load["operation"]
            and type(offset) is int and offset == load["offset"]
            and width in (32, 64) and width == load["width"]
            and 0 <= offset <= size - width // 8 and offset % (width // 8) == 0
            and type(load["signed"]) is bool, "frame-slot")
    return size, alignment, store, load


def check(contract, approval, operands, replacement):
    from .phase6f_renderer import render_scalar_frame, VirtualPrivateFrameRecipe
    require(approval.get("replacementKind") == "virtual_private_frame"
            and approval.get("rendererSemanticContractId") == SCALAR
            and approval.get("proofStatus") == "approved"
            and approval.get("architectureSemanticsPreserved") is True
            and not contract["target"] and not contract["control"]
            and not any(contract[k] for k in ("volatile", "memory", "cc")), "frame-approval")
    size, alignment, store, load = _slot(contract.get("privateFrame"))
    src, dst = store["operand"], load["operand"]
    require(type(src) is int and type(dst) is int and src != dst
            and set(operands) == {src, dst}
            and operands[src]["access"] == "input" and operands[dst]["access"] == "output"
            and all(o["width"] == 64 and o["tie"] is None for o in operands.values()),
            "frame-operands")
    expected = render_scalar_frame(VirtualPrivateFrameRecipe.storage_identifier,
                                   size, alignment, store["offset"], store["width"],
                                   load["signed"], operands[dst]["expression"],
                                   operands[src]["expression"])
    require(expected == replacement, "frame-replacement")
