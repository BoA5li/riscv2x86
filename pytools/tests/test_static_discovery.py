import json
from dataclasses import make_dataclass

import pytest

from riscv2x86_py import l2_compiler_interface as interface

Request = make_dataclass("Request", ["runtime_registry_template", "translation_command",
                                     "translation_artifacts", "validation_unit"])


def registry():
    profile = "rv64gc-user-to-x86_64-user"
    providers = []
    for kind, name, dimension, capability in (
        ("operand", "operand-v2", "logical_operands", "logical_operand_observation"),
        ("effect", "scalar-effect-v2", "shell_semantics", "shell_observation"),
    ):
        schema = f"riscv2x86.auto-l2-{kind}-runner.v1"
        providers.append(dict(providerId="automatic-l2-" + name, bindingKind="automatic",
                              validatorType=f"automatic-l2-{kind}-differential",
                              configSchemaVersion=schema, config={"schemaVersion": schema},
                              supportedPatterns=["scalar"], supportedDimensions=[dimension],
                              executionProfiles=[profile], requiredCapabilities=[capability],
                              fragmentIds=[]))
    return dict(schemaVersion="riscv2x86.l2-requirement-driven-registry.v3",
                executionProfile=profile, providerSelectionUnit="fragment",
                semanticProfileSource="translated-report", providers=providers)


@pytest.mark.parametrize("other", ["scalar", "memory_store", "privileged_read", "fence", None])
def test_multifragment_dispatch(tmp_path, other):
    validators = {"L2": {"type": "requirement-driven", "config": registry()},
                  "L1": {"type": "automatic-l1-functional-differential"}}
    req = Request({"validators": validators}, ("riscv2x86_py.automatic_translation_command",),
                  {}, "program")
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"findings": [
        dict(translationOutcome="emitted", approvalArtifact=dict(l2PatternKind=p))
        for p in ("scalar", other)]}))
    routed = interface.resolve_automatic(req, report)
    assert interface.enabled(routed) == (other in {"scalar", "memory_store"})
    assert routed.runtime_registry_template["validators"]["L1"] == validators["L1"]
    assert not interface.enabled(req)


@pytest.mark.parametrize("change", [dict(bindingKind="explicit"), dict(bindingKind="runtime_adapter"),
                                   dict(providerId="custom"), dict(fragmentIds=["fixed"]),
                                   dict(validatorType="controlled-system-validation"),
                                   dict(configSchemaVersion="unknown")])
def test_preserve_other_providers(change):
    config = registry()
    assert interface._automatic_catalog(config)
    config["providers"][1].update(change)
    assert not interface._automatic_catalog(config)
