"""Contract-driven L3 validation without cross-ISA hardware-state equality."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import math
from pathlib import Path
import random
import re
import shutil
import statistics
import subprocess
from typing import Callable, Mapping, Sequence

from .l1_differential import ARCHITECTURAL_COMPARISON_POLICY, L1_COMPARISON_POLICY
from .l2_concurrency_runner import (
    L2ConcurrencyRunnerConfig, load_l2_concurrency_runner_config,
    run_l2_concurrency_differential,
)
from .l2_effect_trace_differential import (
    L2EffectRunnerConfig, load_l2_effect_runner_config,
    run_l2_effect_trace_differential,
)
from .translation_validation import ValidationLayerResult, ValidationLevel, ValidationProfile
from .validation_status import ValidationStatus, PreservationMode


EXPERIMENT_CONTRACT_SCHEMA = "riscv2x86.microarchitecture-experiment-contract.v1"
EXPERIMENT_CONTRACT_BOUND_SCHEMA = "riscv2x86.microarchitecture-experiment-contract.v2"
EXPERIMENT_CONTRACT_TRACE_SCHEMA = "riscv2x86.microarchitecture-experiment-contract.v3"
EXPERIMENT_CONTRACT_CAMPAIGN_SCHEMA = "riscv2x86.microarchitecture-experiment-contract.v4"
EXPERIMENT_CONTRACT_STATISTICAL_SCHEMA = "riscv2x86.microarchitecture-experiment-contract.v5"
EXPERIMENT_CONTRACT_SPECIALIZED_SCHEMA = "riscv2x86.microarchitecture-experiment-contract.v6"
EXPERIMENT_RUNNER_SCHEMA = "riscv2x86.l3-experiment-runner.v1"
EXPERIMENT_RUNNER_SPECIALIZED_SCHEMA = "riscv2x86.l3-experiment-runner.v2"
EXPERIMENT_REPORT_SCHEMA = "riscv2x86.l3-experiment-report.v1"
EXPERIMENT_REPORT_TRACE_SCHEMA = "riscv2x86.l3-experiment-report.v2"
EXPERIMENT_REPORT_CAMPAIGN_SCHEMA = "riscv2x86.l3-experiment-report.v3"
EXPERIMENT_REPORT_STATISTICAL_SCHEMA = "riscv2x86.l3-experiment-report.v4"
EXPERIMENT_REPORT_SPECIALIZED_SCHEMA = "riscv2x86.l3-experiment-report.v5"
_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
_PRESERVATION = {
    "microarchitecture_intent_preserved", "microarchitecture_strengthened", "best_effort",
}
_EXPERIMENT_CLASSES = {"memory_access", "control_flow", "statistical", "synchronization", "side_channel_speculation"}
_METHODS = {"bootstrap_median_effect_v1", "mean_effect_ci_v1"}
_DIRECTIONS = {"increase", "decrease", "nonzero"}
_ENV_FIELDS = {"cpuModel", "microcode", "kernel", "emulator", "emulatorArguments", "governor",
               "turbo", "cpuAffinity", "numaNode", "pageSize", "aslr"}


def _digest(value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return "sha256:" + sha256(raw.encode()).hexdigest()


def _file_digest(path: Path) -> str:
    return "sha256:" + sha256(path.read_bytes()).hexdigest()


def _fields(value: Mapping[str, object], expected: set[str], label: str) -> None:
    if set(value) != expected:
        raise ValueError(label + " fields are incomplete or unknown")


def _string(value: Mapping[str, object], name: str, label: str) -> str:
    item = value.get(name)
    if not isinstance(item, str) or not item:
        raise ValueError(f"{label}.{name} must be a non-empty string")
    return item


def _integer(value: Mapping[str, object], name: str, label: str, *, minimum: int = 0) -> int:
    item = value.get(name)
    if isinstance(item, bool) or not isinstance(item, int) or item < minimum:
        raise ValueError(f"{label}.{name} must be an integer >= {minimum}")
    return item


def _number(value: Mapping[str, object], name: str, label: str) -> float:
    item = value.get(name)
    if isinstance(item, bool) or not isinstance(item, (int, float)) or not math.isfinite(item):
        raise ValueError(f"{label}.{name} must be a finite number")
    return float(item)


def _strings(value: object, label: str, *, nonempty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or (nonempty and not value) or not all(isinstance(x, str) and x for x in value):
        raise ValueError(label + " must be a canonical string array")
    result = tuple(value)
    if result != tuple(sorted(set(result))):
        raise ValueError(label + " must be unique and sorted")
    return result


@dataclass(frozen=True)
class LogicalAccess:
    event_id: str
    object_id: str
    offset: int
    size: int
    access: str
    alignment: int
    atomicity: str
    required_ordering: str
    ordering_predecessors: tuple[str, ...]


@dataclass(frozen=True)
class LogicalControlEvent:
    event_id: str
    kind: str
    subject: str
    outcome: str
    ordering_predecessors: tuple[str, ...]


@dataclass(frozen=True)
class MetricContract:
    metric_id: str
    source_metric: str
    target_metric: str
    observation_domain: str
    statistical_test: str
    direction: str
    minimum_absolute_effect_size: float
    confidence_level: float


@dataclass(frozen=True)
class ExperimentContract:
    experiment_id: str
    translation_plan_id: str
    proof_identity: str
    source_intent: str
    target_strategy: str
    strategy_registration_id: str
    preservation_level: str
    experiment_classes: tuple[str, ...]
    required_access_pattern: tuple[LogicalAccess, ...]
    approved_extra_accesses: tuple[str, ...]
    required_control_flow: tuple[LogicalControlEvent, ...]
    required_sync_semantics: tuple[str, ...]
    metrics: tuple[MetricContract, ...]
    calibration_protocol: str
    sample_count: int
    warmup_count: int
    random_seed: int
    affinity_policy: str
    noise_policy: str
    source_environment_requirements: Mapping[str, object]
    target_environment_requirements: Mapping[str, object]
    known_non_equivalences: tuple[str, ...]
    complete: bool
    payload: Mapping[str, object]
    intent_profile_identity: str = ""
    requirement_identity: str = ""
    approved_target_relation_identity: str = ""
    program_id: str = ""

    @property
    def identity(self) -> str:
        return _digest(self.payload)

    def __post_init__(self) -> None:
        if not self.experiment_id or not self.translation_plan_id or not _SHA256.fullmatch(self.proof_identity):
            raise ValueError("experiment identity is incomplete")
        trace_contract = self.payload.get('schemaVersion') in {'riscv2x86.compiler-region-trace-experiment.v1','riscv2x86.compiler-region-trace-experiment.v2','riscv2x86.compiler-region-trace-experiment.v3','riscv2x86.compiler-region-trace-experiment.v4','riscv2x86.compiler-region-trace-experiment.v5','riscv2x86.compiler-region-trace-experiment.v6'}
        levels = _PRESERVATION | ({'bounded_execution_intent'} if trace_contract else set())
        classes = _EXPERIMENT_CLASSES | ({'cache_model'} if trace_contract else set())
        if self.preservation_level not in levels or not self.strategy_registration_id:
            raise ValueError("preservation/target strategy registration is invalid")
        if set(self.experiment_classes) - classes or not self.experiment_classes:
            raise ValueError("experiment classes are invalid")
        if self.experiment_classes != tuple(sorted(set(self.experiment_classes))):
            raise ValueError("experiment classes must be canonical")
        if ("memory_access" in self.experiment_classes and not self.required_access_pattern
                and self.payload.get("schemaVersion") not in {"riscv2x86.compiler-region-trace-experiment.v3","riscv2x86.compiler-region-trace-experiment.v4"}):
            raise ValueError("memory-access experiment requires a logical access pattern")
        if "control_flow" in self.experiment_classes and not self.required_control_flow:
            raise ValueError("control-flow experiment requires logical control events")
        if ("statistical" in self.experiment_classes and not self.metrics and
                self.payload.get("baseSchemaVersion", self.payload["schemaVersion"]) != EXPERIMENT_CONTRACT_STATISTICAL_SCHEMA):
            raise ValueError("statistical experiment requires metrics")
        if self.sample_count <= 1 or self.warmup_count < 0 or not self.complete:
            raise ValueError("sample/warmup/complete contract is invalid")


@dataclass(frozen=True)
class ExperimentRunnerConfig:
    base_l2_kind: str
    base_concurrency_config: L2ConcurrencyRunnerConfig | None
    base_effect_config: L2EffectRunnerConfig | None
    contract_path: str
    contract_digest: str
    source_runner_id: str
    target_runner_id: str
    source_command: tuple[str, ...]
    target_command: tuple[str, ...]
    timeout_seconds: int
    comparison_policy: str = ARCHITECTURAL_COMPARISON_POLICY
    schema_version: str = EXPERIMENT_RUNNER_SCHEMA
    specialized_mechanism_registry: Mapping[str, object] | None = None
    specialized_capabilities: Mapping[str, object] | None = None

    def __post_init__(self) -> None:
        from .native_project_comparison import PROCESS_POLICY
        policies = ({PROCESS_POLICY} if self.base_l2_kind == "compiler-interface"
                    else {ARCHITECTURAL_COMPARISON_POLICY, L1_COMPARISON_POLICY})
        if (self.schema_version not in {EXPERIMENT_RUNNER_SCHEMA, EXPERIMENT_RUNNER_SPECIALIZED_SCHEMA}
                or self.comparison_policy not in policies):
            raise ValueError("L3 runner schema/policy is invalid")
        if self.schema_version == EXPERIMENT_RUNNER_SCHEMA and (self.specialized_mechanism_registry is not None or
                                                                   self.specialized_capabilities is not None):
            raise ValueError("legacy L3 runner cannot inject a specialized mechanism registry")
        if self.schema_version == EXPERIMENT_RUNNER_SPECIALIZED_SCHEMA and (
                not isinstance(self.specialized_mechanism_registry, Mapping) or
                not isinstance(self.specialized_capabilities, Mapping)):
            raise ValueError("specialized L3 runner requires explicit mechanism registry and capabilities")
        if self.base_l2_kind not in {"concurrency", "effect", "compiler-interface"}:
            raise ValueError("L3 base L2 kind is invalid")
        if (self.base_l2_kind == "concurrency") != (self.base_concurrency_config is not None):
            raise ValueError("L3 concurrency base configuration is inconsistent")
        if (self.base_l2_kind == "effect") != (self.base_effect_config is not None):
            raise ValueError("L3 effect base configuration is inconsistent")
        if not _SHA256.fullmatch(self.contract_digest) or self.timeout_seconds <= 0:
            raise ValueError("L3 contract digest/timeout is invalid")
        if not self.source_runner_id or not self.target_runner_id or not self.source_command or not self.target_command:
            raise ValueError("L3 runner identity/commands are incomplete")


@dataclass(frozen=True)
class PlatformReport:
    side: str
    runner_id: str
    contract_identity: str
    calibration_protocol: str
    random_seed: int
    affinity_policy: str
    noise_policy: str
    warmups_completed: int
    environment: Mapping[str, object]
    logical_accesses: tuple[LogicalAccess, ...]
    control_flow: tuple[LogicalControlEvent, ...]
    sync_observations: tuple[str, ...]
    metric_samples: Mapping[str, tuple[tuple[float, ...], tuple[float, ...]]]
    logical_trace: Mapping[str, object] | None = None
    machine_trace: Mapping[str, object] | None = None
    campaign_observation: Mapping[str, object] | None = None
    statistical_observation: Mapping[str, object] | None = None
    specialized_observation: Mapping[str, object] | None = None

    @property
    def identity(self) -> str:
        return _digest(asdict(self))


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


CommandRunner = Callable[[Sequence[str], str, int], CommandResult]


def _parse_access(raw: Mapping[str, object], label: str) -> LogicalAccess:
    _fields(raw, {"eventId", "objectId", "offset", "size", "access", "alignment", "atomicity",
                  "requiredOrdering", "orderingPredecessors"}, label)
    access = _string(raw, "access", label)
    if access not in {"read", "write", "read_write"}:
        raise ValueError(label + ".access is invalid")
    return LogicalAccess(
        _string(raw, "eventId", label), _string(raw, "objectId", label),
        _integer(raw, "offset", label), _integer(raw, "size", label, minimum=1), access,
        _integer(raw, "alignment", label, minimum=1), _string(raw, "atomicity", label),
        _string(raw, "requiredOrdering", label),
        _strings(raw.get("orderingPredecessors"), label + ".orderingPredecessors"),
    )


def _parse_control(raw: Mapping[str, object], label: str) -> LogicalControlEvent:
    _fields(raw, {"eventId", "kind", "subject", "outcome", "orderingPredecessors"}, label)
    return LogicalControlEvent(
        _string(raw, "eventId", label), _string(raw, "kind", label),
        _string(raw, "subject", label), _string(raw, "outcome", label),
        _strings(raw.get("orderingPredecessors"), label + ".orderingPredecessors"),
    )


def _parse_array(value: object, parser: Callable[[Mapping[str, object], str], object], label: str) -> tuple:
    if not isinstance(value, list):
        raise ValueError(label + " must be an array")
    result = []
    for index, raw in enumerate(value):
        if not isinstance(raw, Mapping):
            raise ValueError(label + " item must be an object")
        result.append(parser(raw, f"{label}[{index}]"))
    ids = tuple(getattr(item, "event_id") for item in result)
    if ids != tuple(sorted(set(ids))):
        raise ValueError(label + " event IDs must be unique and sorted")
    known = set(ids)
    if any(not set(getattr(item, "ordering_predecessors")) <= known for item in result):
        raise ValueError(label + " has unknown ordering predecessor")
    graph = {item.event_id: item.ordering_predecessors for item in result}
    visiting, visited = set(), set()
    def visit(event_id: str) -> None:
        if event_id in visiting:
            raise ValueError(label + " partial order contains a cycle")
        if event_id in visited:
            return
        visiting.add(event_id)
        for predecessor in graph[event_id]:
            visit(predecessor)
        visiting.remove(event_id)
        visited.add(event_id)
    for event_id in graph:
        visit(event_id)
    return tuple(result)


def load_experiment_contract(path: str | Path) -> ExperimentContract:
    return parse_experiment_contract(json.loads(Path(path).read_text(encoding="utf-8")))


def parse_experiment_contract(value: object) -> ExperimentContract:
    if not isinstance(value, Mapping):
        raise ValueError("experiment contract must be an object")
    if value.get("schemaVersion") in {"riscv2x86.compiler-region-trace-experiment.v1","riscv2x86.compiler-region-trace-experiment.v2", "riscv2x86.compiler-region-trace-experiment.v3", "riscv2x86.compiler-region-trace-experiment.v4","riscv2x86.compiler-region-trace-experiment.v5","riscv2x86.compiler-region-trace-experiment.v6"}:
        from .l3_qemu_memory_route import parse_contract
        return parse_contract(value)
    from .l3_property_bindings import PROPERTY_CONTRACT_SCHEMA
    if value.get("schemaVersion") == PROPERTY_CONTRACT_SCHEMA:
        base_schema = value.get("baseSchemaVersion")
        if base_schema not in {EXPERIMENT_CONTRACT_BOUND_SCHEMA, EXPERIMENT_CONTRACT_TRACE_SCHEMA,
                EXPERIMENT_CONTRACT_CAMPAIGN_SCHEMA, EXPERIMENT_CONTRACT_STATISTICAL_SCHEMA,
                EXPERIMENT_CONTRACT_SPECIALIZED_SCHEMA}:
            raise ValueError("L3 property contract base schema invalid")
        if "propertyBindings" not in value:
            raise ValueError("L3 property contract bindings missing")
        base = dict(value)
        base.pop("baseSchemaVersion")
        base.pop("propertyBindings")
        base["schemaVersion"] = base_schema
        contract = parse_experiment_contract(base)
        from dataclasses import replace
        contract = replace(contract, payload=dict(value))
        from .l3_property_bindings import validate_property_bindings
        bindings = value["propertyBindings"]
        if not isinstance(bindings, list) or not bindings:
            raise ValueError("L3 property contract bindings missing")
        properties = [{name: binding[name] for name in ("propertyId", "dimension", "unit")}
                      for binding in bindings if isinstance(binding, dict)]
        validate_property_bindings(contract, properties)
        return contract
    fields = {"schemaVersion", "experimentId", "translationPlanId", "proofIdentity", "sourceIntent",
              "targetStrategy", "strategyRegistrationId", "preservationLevel", "experimentClasses",
              "requiredAccessPattern", "approvedExtraAccesses", "requiredControlFlow",
              "requiredSyncSemantics", "metrics", "calibrationProtocol", "sampleCount", "warmupCount",
              "randomSeed", "affinityPolicy", "noisePolicy", "sourceEnvironmentRequirements",
              "targetEnvironmentRequirements", "knownNonEquivalences", "complete"}
    schema = value.get("schemaVersion")
    if schema not in {EXPERIMENT_CONTRACT_SCHEMA, EXPERIMENT_CONTRACT_BOUND_SCHEMA,
                      EXPERIMENT_CONTRACT_TRACE_SCHEMA, EXPERIMENT_CONTRACT_CAMPAIGN_SCHEMA,
                      EXPERIMENT_CONTRACT_STATISTICAL_SCHEMA, EXPERIMENT_CONTRACT_SPECIALIZED_SCHEMA}:
        raise ValueError("experiment contract schema unsupported")
    _fields(value, fields | ({"intentProfileIdentity", "requirementIdentity",
                             "approvedTargetRelationIdentity", "programId"}
                             if schema != EXPERIMENT_CONTRACT_SCHEMA else set()) |
            ({"traceContract"} if schema == EXPERIMENT_CONTRACT_TRACE_SCHEMA else set()) |
            ({"campaignContract"} if schema == EXPERIMENT_CONTRACT_CAMPAIGN_SCHEMA else set()) |
            ({"statisticalExperiment"} if schema == EXPERIMENT_CONTRACT_STATISTICAL_SCHEMA else set()) |
            ({"specializedExperiment"} if schema == EXPERIMENT_CONTRACT_SPECIALIZED_SCHEMA else set()), "experiment contract")
    profile_identity = ""
    requirement_identity = ""
    relation_identity = ""
    program_id = ""
    if schema != EXPERIMENT_CONTRACT_SCHEMA:
        profile_identity = _string(value, "intentProfileIdentity", "contract")
        requirement_identity = _string(value, "requirementIdentity", "contract")
        relation_identity = _string(value, "approvedTargetRelationIdentity", "contract")
        program_id = _string(value, "programId", "contract")
        if not all(_SHA256.fullmatch(item) for item in
                   (profile_identity, requirement_identity, relation_identity)):
            raise ValueError("L3 contract intent/requirement identities invalid")
    if schema == EXPERIMENT_CONTRACT_TRACE_SCHEMA:
        from .l3_attributed_traces import parse_trace_contract
        trace_contract = parse_trace_contract(value["traceContract"])
        if trace_contract["fragmentId"] == "":
            raise ValueError("trace contract fragment missing")
    if schema == EXPERIMENT_CONTRACT_CAMPAIGN_SCHEMA:
        from .l3_concurrency_campaign import parse_campaign
        parse_campaign(value["campaignContract"])
        if "synchronization" not in value["experimentClasses"]:
            raise ValueError("campaign requires synchronization experiment class")
    if schema == EXPERIMENT_CONTRACT_STATISTICAL_SCHEMA:
        from .l3_statistical_experiment import parse_experiment
        experiment = parse_experiment(value["statisticalExperiment"])
        if ("statistical" not in value["experimentClasses"] or
                experiment["programId"] != program_id or experiment["proofIdentity"] != value["proofIdentity"] or
                value["metrics"] != [] or value["sampleCount"] != experiment["roundCount"] or
                value["randomSeed"] != experiment["randomSeed"] or
                value["warmupCount"] != experiment["warmupsPerRound"] or
                value["noisePolicy"] != experiment["exclusionRule"] or
                value["calibrationProtocol"] != "paired-round-cluster-bootstrap-v1"):
            raise ValueError("statistical experiment proof/program/class or legacy metric binding mismatch")
    if schema == EXPERIMENT_CONTRACT_SPECIALIZED_SCHEMA:
        from .l3_specialized_experiment import parse_contract
        specialized = parse_contract(value["specializedExperiment"])
        if (value["experimentClasses"] != ["side_channel_speculation"] or value["metrics"] != [] or
                specialized["programId"] != program_id or specialized["proofIdentity"] != value["proofIdentity"] or
                specialized["profileIdentity"] != profile_identity or
                specialized["targetRelationIdentity"] != relation_identity or
                specialized["sampleCount"] != value["sampleCount"] or
                specialized["warmupCount"] != value["warmupCount"]):
            raise ValueError("specialized experiment proof, profile or sampling binding mismatch")
    raw_metrics = value.get("metrics")
    if not isinstance(raw_metrics, list):
        raise ValueError("metrics must be an array")
    metrics = []
    for index, raw in enumerate(raw_metrics):
        if not isinstance(raw, Mapping):
            raise ValueError("metric must be an object")
        label = f"metrics[{index}]"
        _fields(raw, {"metricId", "sourceMetric", "targetMetric", "observationDomain", "statisticalTest",
                      "acceptanceCriteria"}, label)
        criteria = raw.get("acceptanceCriteria")
        if not isinstance(criteria, Mapping):
            raise ValueError(label + ".acceptanceCriteria must be an object")
        _fields(criteria, {"direction", "minimumAbsoluteEffectSize", "confidenceLevel"}, label + ".acceptanceCriteria")
        method = _string(raw, "statisticalTest", label)
        direction = _string(criteria, "direction", label + ".acceptanceCriteria")
        confidence = _number(criteria, "confidenceLevel", label + ".acceptanceCriteria")
        if method not in _METHODS or direction not in _DIRECTIONS or not 0.5 < confidence < 1:
            raise ValueError(label + " statistical declaration is invalid")
        metrics.append(MetricContract(
            _string(raw, "metricId", label), _string(raw, "sourceMetric", label),
            _string(raw, "targetMetric", label), _string(raw, "observationDomain", label), method,
            direction, _number(criteria, "minimumAbsoluteEffectSize", label + ".acceptanceCriteria"), confidence,
        ))
    metric_ids = tuple(item.metric_id for item in metrics)
    if metric_ids != tuple(sorted(set(metric_ids))):
        raise ValueError("metric IDs must be unique and sorted")
    source_env, target_env = value.get("sourceEnvironmentRequirements"), value.get("targetEnvironmentRequirements")
    if not isinstance(source_env, Mapping) or not isinstance(target_env, Mapping):
        raise ValueError("environment requirements must be objects")
    if not set(source_env) <= _ENV_FIELDS or not set(target_env) <= _ENV_FIELDS:
        raise ValueError("environment requirement fields are unknown")
    complete = value.get("complete")
    if not isinstance(complete, bool):
        raise ValueError("complete must be boolean")
    return ExperimentContract(
        _string(value, "experimentId", "contract"), _string(value, "translationPlanId", "contract"),
        _string(value, "proofIdentity", "contract"), _string(value, "sourceIntent", "contract"),
        _string(value, "targetStrategy", "contract"), _string(value, "strategyRegistrationId", "contract"),
        _string(value, "preservationLevel", "contract"),
        _strings(value.get("experimentClasses"), "experimentClasses", nonempty=True),
        _parse_array(value.get("requiredAccessPattern"), _parse_access, "requiredAccessPattern"),
        _strings(value.get("approvedExtraAccesses"), "approvedExtraAccesses"),
        _parse_array(value.get("requiredControlFlow"), _parse_control, "requiredControlFlow"),
        _strings(value.get("requiredSyncSemantics"), "requiredSyncSemantics"), tuple(metrics),
        _string(value, "calibrationProtocol", "contract"), _integer(value, "sampleCount", "contract", minimum=2),
        _integer(value, "warmupCount", "contract"), _integer(value, "randomSeed", "contract"),
        _string(value, "affinityPolicy", "contract"), _string(value, "noisePolicy", "contract"),
        dict(source_env), dict(target_env),
        _strings(value.get("knownNonEquivalences"), "knownNonEquivalences", nonempty=True),
        complete, dict(value), profile_identity, requirement_identity, relation_identity, program_id,
    )


def _command(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(x, str) and x for x in value):
        raise ValueError(label + " must be a non-empty command array")
    return tuple(value)


def load_l3_experiment_runner_config(value: Mapping[str, object]) -> ExperimentRunnerConfig:
    schema = value.get("schemaVersion") if isinstance(value, Mapping) else None
    _fields(value, {"schemaVersion", "comparisonPolicy", "baseL2Kind", "baseL2Runner", "contractPath",
                    "contractDigest", "sourceRunnerId", "targetRunnerId", "sourceCommand", "targetCommand",
                    "timeoutSeconds"} | ({"specializedMechanismRegistry", "specializedCapabilities"}
                                       if schema == EXPERIMENT_RUNNER_SPECIALIZED_SCHEMA else set()), "L3 runner")
    base_kind = _string(value, "baseL2Kind", "runner")
    base = value.get("baseL2Runner")
    if base_kind == "compiler-interface":
        if base is not None:
            raise ValueError("compiler-interface L3 consumes prior L2 evidence")
    elif not isinstance(base, Mapping):
        raise ValueError("baseL2Runner must be an object")
    return ExperimentRunnerConfig(
        base_kind,
        load_l2_concurrency_runner_config(base) if base_kind == "concurrency" else None,
        load_l2_effect_runner_config(base) if base_kind == "effect" else None,
        _string(value, "contractPath", "runner"), _string(value, "contractDigest", "runner"),
        _string(value, "sourceRunnerId", "runner"), _string(value, "targetRunnerId", "runner"),
        _command(value.get("sourceCommand"), "sourceCommand"),
        _command(value.get("targetCommand"), "targetCommand"),
        _integer(value, "timeoutSeconds", "runner", minimum=1),
        _string(value, "comparisonPolicy", "runner"), _string(value, "schemaVersion", "runner"),
        value.get("specializedMechanismRegistry"), value.get("specializedCapabilities"),
    )


def parse_platform_report(value: Mapping[str, object], *, side: str, runner_id: str,
                          contract: ExperimentContract, measurement_only=False) -> PlatformReport:
    trace_enabled = contract.payload.get("baseSchemaVersion", contract.payload["schemaVersion"]) == EXPERIMENT_CONTRACT_TRACE_SCHEMA
    campaign_enabled = contract.payload.get("baseSchemaVersion", contract.payload["schemaVersion"]) == EXPERIMENT_CONTRACT_CAMPAIGN_SCHEMA
    statistical_enabled = contract.payload.get("baseSchemaVersion", contract.payload["schemaVersion"]) == EXPERIMENT_CONTRACT_STATISTICAL_SCHEMA
    specialized_enabled = contract.payload.get("baseSchemaVersion", contract.payload["schemaVersion"]) == EXPERIMENT_CONTRACT_SPECIALIZED_SCHEMA
    functional_fields = {"logicalAccesses", "controlFlow", "syncObservations"}
    if measurement_only:
        value = {key: item for key, item in value.items() if key not in functional_fields}
    _fields(value, {"schemaVersion", "side", "runnerId", "contractIdentity", "calibrationProtocol",
                    "randomSeed", "affinityPolicy", "noisePolicy",
                    "warmupsCompleted", "environment", "metricSamples"} |
            (set() if measurement_only else functional_fields) |
            ({"logicalTrace", "machineTrace"} if trace_enabled else set()) |
            ({"campaignObservation"} if campaign_enabled else set()) |
            ({"statisticalObservation"} if statistical_enabled else set()) |
            ({"specializedObservation"} if specialized_enabled else set()), "L3 report")
    if value.get("schemaVersion") != (EXPERIMENT_REPORT_TRACE_SCHEMA if trace_enabled else
                                      EXPERIMENT_REPORT_CAMPAIGN_SCHEMA if campaign_enabled else
                                      EXPERIMENT_REPORT_STATISTICAL_SCHEMA if statistical_enabled else
                                      EXPERIMENT_REPORT_SPECIALIZED_SCHEMA if specialized_enabled else EXPERIMENT_REPORT_SCHEMA):
        raise ValueError("L3 report schema unsupported")
    if (_string(value, "side", "report") != side or _string(value, "runnerId", "report") != runner_id or
            _string(value, "contractIdentity", "report") != contract.identity):
        raise ValueError("L3 report side/runner/contract binding mismatch")
    environment = value.get("environment")
    if not isinstance(environment, Mapping) or set(environment) != _ENV_FIELDS:
        raise ValueError("L3 environment fields are incomplete or unknown")
    if not all(isinstance(x, (str, int, bool)) and not (isinstance(x, str) and not x) for x in environment.values()):
        raise ValueError("L3 environment values are invalid")
    raw_samples = value.get("metricSamples")
    if not isinstance(raw_samples, Mapping) or tuple(raw_samples) != tuple(sorted(raw_samples)):
        raise ValueError("metricSamples must be a sorted object")
    samples = {}
    for metric_id, raw in raw_samples.items():
        if not isinstance(raw, Mapping):
            raise ValueError("metric sample must be an object")
        _fields(raw, {"baseline", "treatment"}, "metric sample")
        pair = []
        for name in ("baseline", "treatment"):
            data = raw.get(name)
            if not isinstance(data, list) or len(data) != contract.sample_count or not all(
                    isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x) for x in data):
                raise ValueError("metric raw sample count/value is invalid")
            pair.append(tuple(float(x) for x in data))
        samples[str(metric_id)] = (pair[0], pair[1])
    expected_metrics = {m.source_metric if side == "source" else m.target_metric for m in contract.metrics}
    if set(samples) != expected_metrics:
        raise ValueError("metric report coverage mismatch")
    return PlatformReport(
        side, runner_id, contract.identity, _string(value, "calibrationProtocol", "report"),
        _integer(value, "randomSeed", "report"), _string(value, "affinityPolicy", "report"),
        _string(value, "noisePolicy", "report"),
        _integer(value, "warmupsCompleted", "report"), dict(environment),
        () if measurement_only else _parse_array(value.get("logicalAccesses"), _parse_access, "logicalAccesses"),
        () if measurement_only else _parse_array(value.get("controlFlow"), _parse_control, "controlFlow"),
        () if measurement_only else _strings(value.get("syncObservations"), "syncObservations"), samples,
        value["logicalTrace"] if trace_enabled else None,
        value["machineTrace"] if trace_enabled else None,
        value["campaignObservation"] if campaign_enabled else None,
        value["statisticalObservation"] if statistical_enabled else None,
        value["specializedObservation"] if specialized_enabled else None,
    )


def _environment_matches(actual: Mapping[str, object], required: Mapping[str, object]) -> bool:
    return set(required) <= _ENV_FIELDS and all(actual.get(key) == expected for key, expected in required.items())


def _logical_checks(report: PlatformReport, contract: ExperimentContract, *, calibration_only=False) -> tuple[str, ...]:
    reasons = []
    if (report.calibration_protocol != contract.calibration_protocol or
            report.random_seed != contract.random_seed or
            report.affinity_policy != contract.affinity_policy or report.noise_policy != contract.noise_policy or
            report.warmups_completed < contract.warmup_count):
        reasons.append("calibration-or-warmup-mismatch")
    if calibration_only:
        return tuple(reasons)
    required_access = {item.event_id: item for item in contract.required_access_pattern}
    actual_access = {item.event_id: item for item in report.logical_accesses}
    if not set(required_access) <= set(actual_access):
        reasons.append("required-logical-access-missing")
    if set(actual_access) - set(required_access) - set(contract.approved_extra_accesses):
        reasons.append("unapproved-explicit-access")
    if any(actual_access.get(key) != item for key, item in required_access.items()):
        reasons.append("logical-access-semantics-mismatch")
    if report.control_flow != contract.required_control_flow:
        reasons.append("logical-control-flow-mismatch")
    if not set(contract.required_sync_semantics) <= set(report.sync_observations):
        reasons.append("required-sync-semantics-missing")
    return tuple(sorted(set(reasons)))


def _bootstrap_effect_ci(baseline: tuple[float, ...], treatment: tuple[float, ...], *, seed: int,
                         confidence: float, median: bool) -> tuple[float, float, float, float, float, float]:
    center = statistics.median if median else statistics.mean
    effect = center(treatment) - center(baseline)
    baseline_variance = statistics.variance(baseline) if len(baseline) > 1 else 0.0
    variance = statistics.variance(treatment) if len(treatment) > 1 else 0.0
    pooled = math.sqrt((baseline_variance + variance) / 2) if len(baseline) > 1 else 0.0
    standardized = effect / pooled if pooled else (math.copysign(math.inf, effect) if effect else 0.0)
    rng = random.Random(seed)
    effects = []
    for _ in range(1000):
        b = [baseline[rng.randrange(len(baseline))] for _ in baseline]
        t = [treatment[rng.randrange(len(treatment))] for _ in treatment]
        effects.append(center(t) - center(b))
    effects.sort()
    alpha = (1 - confidence) / 2
    low = effects[max(0, int(alpha * len(effects)))]
    high = effects[min(len(effects) - 1, int((1 - alpha) * len(effects)) - 1)]
    return effect, standardized, low, high, baseline_variance, variance


def _metric_summary(report: PlatformReport, metric: MetricContract, contract: ExperimentContract) -> Mapping[str, object]:
    name = metric.source_metric if report.side == "source" else metric.target_metric
    baseline, treatment = report.metric_samples[name]
    median = metric.statistical_test == "bootstrap_median_effect_v1"
    effect, standardized, low, high, baseline_variance, variance = _bootstrap_effect_ci(
        baseline, treatment, seed=contract.random_seed, confidence=metric.confidence_level, median=median,
    )
    direction_ok = ((metric.direction == "increase" and low > 0) or
                    (metric.direction == "decrease" and high < 0) or
                    (metric.direction == "nonzero" and (low > 0 or high < 0)))
    accepted = direction_ok and abs(standardized) >= metric.minimum_absolute_effect_size
    # A finite sample that does not establish the declared effect is not by
    # itself evidence of the opposite effect. Reserve FAILED for a confidence
    # interval wholly supporting the contrary direction.
    contradicted = ((metric.direction == "increase" and high < 0) or
                    (metric.direction == "decrease" and low > 0))
    return {"metricId": metric.metric_id, "side": report.side, "method": metric.statistical_test,
            "sampleCount": len(baseline), "baselineMedian": statistics.median(baseline),
            "treatmentMedian": statistics.median(treatment), "baselineMean": statistics.mean(baseline),
            "treatmentMean": statistics.mean(treatment), "baselineVariance": baseline_variance,
            "treatmentVariance": variance,
            "effect": effect, "standardizedEffect": standardized, "confidenceInterval": [low, high],
            "accepted": accepted, "contradicted": contradicted}


def _run_command(command: Sequence[str], stdin: str, timeout: int) -> CommandResult:
    try:
        result = subprocess.run(command, input=stdin, text=True, capture_output=True, timeout=timeout, check=False)
        return CommandResult(result.returncode, result.stdout, result.stderr)
    except subprocess.TimeoutExpired as exc:
        return CommandResult(-1, str(exc.stdout or ""), str(exc.stderr or ""), True)


def run_l3_experiment_validation(config: ExperimentRunnerConfig, **kwargs: object) -> ValidationLayerResult:
    from .l3_scoped_policy import CLAIM_SCOPE, POLICY, interface_prerequisites, scoped_properties
    scoped = kwargs.get("l3_scope_policy") == POLICY
    prior_layers = kwargs.get("prior_layer_results")
    if scoped != (config.base_l2_kind == "compiler-interface"):
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                     detail="l3.scope.runner-prerequisite-policy-mismatch")
    if scoped and (not isinstance(prior_layers, tuple) or len(prior_layers) != 3
                   or not isinstance(prior_layers[2], ValidationLayerResult)
                   or prior_layers[2].level is not ValidationLevel.L2):
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                     detail="l3.scope.prerequisite-evidence-missing")
    base = (prior_layers[2] if isinstance(prior_layers, tuple) and len(prior_layers) == 3
            and isinstance(prior_layers[2], ValidationLayerResult) and prior_layers[2].level is ValidationLevel.L2
            else run_l2_concurrency_differential(config.base_concurrency_config, **kwargs)
            if config.base_l2_kind == "concurrency" else run_l2_effect_trace_differential(config.base_effect_config, **kwargs))
    if base.status is not ValidationStatus.VERIFIED:
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                     detail="L3 prerequisite L2 evidence unavailable: " + base.status.value)
    plan = kwargs.get("validation_plan")
    if getattr(plan, "profile", None) not in {ValidationProfile.MICROARCH, ValidationProfile.MICROARCH_DIAGNOSTIC}:
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE, detail="L3 requires microarch validation profile")
    from .native_project_comparison import PROCESS_POLICY
    expected_policy = PROCESS_POLICY if scoped else config.comparison_policy
    if kwargs.get("comparison_policy") != expected_policy:
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE, detail="L3 comparison policy mismatch")
    if (not scoped and (getattr(plan, "profile", None) is ValidationProfile.MICROARCH_DIAGNOSTIC) !=
            (config.comparison_policy == L1_COMPARISON_POLICY)):
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                     detail="L3 diagnostic comparison policy/profile mismatch")
    try:
        path = Path(config.contract_path)
        if _file_digest(path) != config.contract_digest:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE, detail="experiment contract digest mismatch")
        contract = load_experiment_contract(path)
    except OSError as exc:
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE, detail="experiment contract unavailable: " + str(exc))
    except (ValueError, json.JSONDecodeError) as exc:
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE, detail="experiment contract invalid: " + str(exc))
    artifact = kwargs.get("translation_artifact")
    if (contract.experiment_id != getattr(plan, "experiment_contract_id", "") or
            contract.translation_plan_id != getattr(artifact, "translation_plan_id", "") or
            contract.proof_identity != getattr(artifact, "proof_identity", "")):
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE, detail="experiment/plan/proof binding mismatch")
    if scoped and (not contract.requirement_identity or kwargs.get("l3_execution_context") is None
                   or "cross-ISA-absolute-cycle-equality-not-claimed" not in contract.known_non_equivalences
                   or any(key in contract.payload for key in (
                       "specializedExperiment", "campaignContract", "traceContract"))):
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                     detail="l3.scope.performance-contract-or-binding-invalid")
    campaign_contract = contract.payload.get("campaignContract")
    statistical_contract = contract.payload.get("statisticalExperiment")
    specialized_contract = contract.payload.get("specializedExperiment")
    if specialized_contract is not None:
        from .l3_specialized_experiment import mechanism_route_status
        if config.schema_version != EXPERIMENT_RUNNER_SPECIALIZED_SCHEMA:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.NEEDS_ROUTE,
                                         detail="l3.specialized.explicit-runner-not-configured")
        route_reasons = mechanism_route_status(specialized_contract,
                                                config.specialized_mechanism_registry,
                                                config.specialized_capabilities)
        if route_reasons:
            status = (ValidationStatus.NEEDS_ROUTE if any("mechanism-unapproved" in r for r in route_reasons)
                      else ValidationStatus.INCONCLUSIVE)
            return ValidationLayerResult(ValidationLevel.L3, status,
                                         detail=json.dumps({"reasonCodes": route_reasons}, sort_keys=True))
        if (specialized_contract["fragmentId"] != getattr(artifact, "fragment_id", None) or
                specialized_contract["profileIdentity"] != contract.intent_profile_identity or
                specialized_contract["targetRelationIdentity"] != contract.approved_target_relation_identity or
                not {"cross-ISA-hardware-equivalence", "identical-cache-or-timing-parameters"} <=
                set(contract.known_non_equivalences)):
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="specialized fragment/claim-boundary identity mismatch")
        if (not isinstance(kwargs.get("target_environment"), Mapping) or
                _digest(kwargs["target_environment"]) != specialized_contract["targetEnvironmentIdentity"]):
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="specialized target environment identity mismatch")
        for side in ("source", "target"):
            if getattr(kwargs.get(side + "_program_artifact"), "artifact_digest", None) != specialized_contract[side + "ArtifactDigest"]:
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=side + " specialized compiled artifact missing or stale")
    if statistical_contract is not None:
        for side in ("source", "target"):
            if (kwargs.get("l3_" + side + "_environment_identity") != statistical_contract[side + "EnvironmentIdentity"] or
                    getattr(kwargs.get(side + "_program_artifact"), "artifact_digest", None) !=
                    statistical_contract[side + "ArtifactDigest"] or
                    kwargs.get("l3_" + side + "_compiler_digest") != statistical_contract[side + "CompilerDigest"]):
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=side + " statistical environment/artifact/compiler binding unavailable")
        if "cross-ISA-absolute-cycle-equality-not-claimed" not in contract.known_non_equivalences:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="L3 statistical raw counter claim boundary missing")
    if campaign_contract is not None:
        if (config.base_l2_kind != "concurrency" or campaign_contract["programId"] != contract.program_id or
                campaign_contract["approvedRelationIdentity"] != contract.approved_target_relation_identity or
                getattr(artifact, "fragment_id", None) not in campaign_contract["memberFragmentIds"] or
                kwargs.get("l3_campaign_semantic_facts_identity") != campaign_contract["semanticFactsIdentity"]):
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="L3 campaign program/member/semantic-facts/L2 prerequisite mismatch")
        try:
            base_detail = json.loads(base.detail)
            if base_detail["contractIdentity"] != campaign_contract["l2ConcurrencyContractIdentity"]:
                raise ValueError("L2 concurrency evidence contract identity mismatch")
            for side in ("source", "target"):
                if kwargs.get("l3_" + side + "_environment_identity") != campaign_contract[side + "Platform"]["environmentIdentity"]:
                    raise ValueError(side + " independent environment identity unavailable or stale")
                program_artifact = kwargs.get(side + "_program_artifact")
                if getattr(program_artifact, "artifact_digest", None) != campaign_contract[side + "Compilation"]["artifactDigest"]:
                    raise ValueError(side + " compiled program artifact mismatch")
        except (ValueError, TypeError, KeyError) as exc:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="L3 campaign prerequisite/binary binding unavailable: " + str(exc))
    trace_contract = contract.payload.get("traceContract")
    if trace_contract is not None and (trace_contract["authorityIdentity"] != getattr(artifact, "l2_authority_identity", None)
                                       or trace_contract["fragmentId"] != getattr(artifact, "fragment_id", None)):
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                     detail="L3 logical trace authority/fragment binding mismatch")
    if trace_contract is not None:
        verifier = kwargs.get("l3_attribution_proof_verifier")
        verifier_path = kwargs.get("l3_attribution_proof_verifier_binary_path")
        verifier_digest = kwargs.get("l3_attribution_proof_verifier_binary_digest")
        try:
            if (not callable(verifier) or not isinstance(verifier_path, (str, Path)) or
                    not _SHA256.fullmatch(str(verifier_digest)) or
                    _file_digest(Path(verifier_path)) != verifier_digest):
                raise ValueError("versioned attribution proof verifier is unavailable")
            for side in ("source", "target"):
                region = trace_contract[side + "Region"]
                if verifier(side, region, None) is not True:
                    raise ValueError(side + " capture/region proof unverified")
                for exclusion in region["approvedExclusions"]:
                    if verifier(side, region, exclusion) is not True:
                        raise ValueError(side + " exclusion proof unverified: " + exclusion["eventId"])
        except (OSError, ValueError, TypeError) as exc:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="L3 attribution proof verification unavailable: " + str(exc))
        for side in ("source", "target"):
            binary_path = kwargs.get("l3_" + side + "_binary_path")
            try:
                if not isinstance(binary_path, (str, Path)) or _file_digest(Path(binary_path)) != trace_contract[side + "Region"]["binaryDigest"]:
                    raise ValueError("compiled region binary unavailable or digest mismatch")
            except (OSError, ValueError) as exc:
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=side + " machine region binary binding unavailable: " + str(exc))
    if contract.requirement_identity:
        from .l3_intent_requirements import parse_l3_requirement_manifest
        try:
            manifest = parse_l3_requirement_manifest(kwargs.get("l3_requirement_manifest"))
            matches = [item for item in manifest.requirements
                       if item["fragmentId"] == getattr(artifact, "fragment_id", None)]
            if (len(matches) != 1 or matches[0]["eligibilityStatus"] != "eligible"
                    or matches[0]["profileIdentity"] != contract.intent_profile_identity
                    or matches[0]["requirementIdentity"] != contract.requirement_identity
                    or matches[0]["proofIdentity"] != contract.proof_identity
                    or matches[0]["programId"] != contract.program_id
                    or matches[0]["approvedTargetRelationIdentity"] !=
                    contract.approved_target_relation_identity):
                raise ValueError("L3 contract/profile/requirement binding mismatch")
            requirement = matches[0]
            from .l3_property_bindings import validate_property_bindings
            properties = scoped_properties(requirement) if scoped else requirement["requiredProperties"]
            validate_property_bindings(contract, properties)
        except ValueError as exc:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="L3 requirement unavailable or stale: " + str(exc))
        # L0/L1 are supplied by the orchestrator, rather than inferred from an
        # L2 runner that can also be called in isolation.
        prior = kwargs.get("prior_layer_results")
        if (not isinstance(prior, tuple) or len(prior) != 3 or
                tuple(x.level for x in prior) != (ValidationLevel.L0, ValidationLevel.L1, ValidationLevel.L2) or
                any(x.status is not ValidationStatus.VERIFIED or not _SHA256.fullmatch(x.evidence_identity)
                    for x in prior)):
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="l3.closure.prerequisite-evidence-missing")
        try:
            l2_detail = json.loads(prior[2].detail)
            l2_scope = (interface_prerequisites(prior, artifact, requirement, kwargs.get("l3_attempt_binding"))
                        if scoped else l2_detail.get("claimScope"))
            from .l2_compiler_interface import RESULT
            if not scoped and (kwargs.get("l3_attempt_binding") is not None or l2_detail.get("schemaVersion") == RESULT):
                from .l3_route_prerequisites import route_scope
                l2_scope = route_scope(prior, artifact, requirement, kwargs.get("l3_attempt_binding"))
            elif not scoped and l2_scope not in {"architectural", "approved_functional_relation"}:
                raise ValueError("L2 claim scope is not approved")
            from .l2_results import L2_FRAGMENT_RESULT_SCHEMAS, L2FragmentResult
            if l2_detail.get("schemaVersion") in L2_FRAGMENT_RESULT_SCHEMAS:
                typed_l2 = L2FragmentResult.from_dict(l2_detail)
                if (typed_l2.evidence_identity != prior[2].evidence_identity or
                        typed_l2.fragment_id != getattr(artifact, "fragment_id", None) or
                        typed_l2.status.value != "verified"):
                    raise ValueError("L2 typed fragment evidence is stale or incomplete")
        except (ValueError, KeyError, TypeError):
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="l3.closure.l2-claim-scope-unavailable")
        diagnostic = getattr(plan, "profile", None) is ValidationProfile.MICROARCH_DIAGNOSTIC
        if not scoped and (diagnostic != (l2_scope == "approved_functional_relation") or
                diagnostic != (getattr(artifact, "preservation_mode", None) is PreservationMode.FUNCTIONAL_EQUIVALENCE_ONLY)):
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="l3.closure.l2-claim-scope-mismatch")
    context = kwargs.get("l3_execution_context")
    if context is not None:
        from .l3_execution_context import L3ExecutionContext
        try:
            if not isinstance(context, L3ExecutionContext):
                raise ValueError("typed context required")
            context.validate(kwargs.get("source_program_artifact"), kwargs.get("target_program_artifact"))
        except (OSError, ValueError, AttributeError) as exc:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="l3.execution.context-invalid: " + str(exc))
    for command in (config.source_command, config.target_command):
        if not (Path(command[0]).is_file() or shutil.which(command[0])):
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="L3 controlled runner unavailable: " + command[0])
    command_runner = kwargs.get("l3_command_runner", _run_command)
    if not callable(command_runner):
        return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE, detail="L3 command runner invalid")
    execution_bindings = {}
    reports = []
    report_bodies = {}
    trace_reports = {}
    campaign_reports = {}
    statistical_reports = {}
    specialized_reports = {}
    summaries = []
    request = {"schemaVersion": EXPERIMENT_RUNNER_SCHEMA, "experimentId": contract.experiment_id,
               "contractIdentity": contract.identity, "sampleCount": contract.sample_count,
               "warmupCount": contract.warmup_count, "randomSeed": contract.random_seed,
               "affinityPolicy": contract.affinity_policy, "noisePolicy": contract.noise_policy,
               "calibrationProtocol": contract.calibration_protocol}
    for side, runner_id, command, requirements in (
            ("source", config.source_runner_id, config.source_command, contract.source_environment_requirements),
            ("target", config.target_runner_id, config.target_command, contract.target_environment_requirements)):
        current = dict(request, side=side, runnerId=runner_id)
        if context is not None:
            current["executionBinding"] = context.request_binding(side)
        try:
            result = command_runner(command, json.dumps(current, sort_keys=True), config.timeout_seconds)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail=side + " runner unavailable: " + str(exc))
        if result.timed_out:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE, detail=side + " runner timed out")
        if result.returncode == 75:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail=side + " required measurement capability unavailable: " + result.stderr)
        if result.returncode:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail=side + " runner failed: " + result.stderr)
        try:
            raw = json.loads(result.stdout)
            if not isinstance(raw, Mapping):
                raise ValueError("report root must be an object")
            if context is not None:
                context.validate(kwargs.get("source_program_artifact"), kwargs.get("target_program_artifact"))
                if raw.get("executionBinding") != current["executionBinding"]:
                    raise ValueError("l3.execution.observer-binding-missing-or-stale")
                # The versioned envelope is independent of the existing metric schema.
                raw = dict(raw)
                raw.pop("executionBinding")
            report = parse_platform_report(raw, side=side, runner_id=runner_id, contract=contract,
                                           measurement_only=scoped)
        except (OSError, ValueError, TypeError) as exc:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail=side + " report invalid: " + str(exc))
        if not _environment_matches(report.environment, requirements):
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail=side + " controlled environment does not satisfy contract")
        if context is not None:
            execution_bindings[side] = current["executionBinding"]
        report_bodies[side] = asdict(report)
        if trace_contract is not None:
            from .l3_attributed_traces import parse_logical_trace, parse_machine_trace
            try:
                logical = parse_logical_trace(report.logical_trace, trace_contract)
                parse_machine_trace(report.machine_trace, trace_contract, side, logical)
            except ValueError as exc:
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=side + " attributed trace invalid: " + str(exc))
            trace_reports[side] = {"logicalTrace": report.logical_trace, "machineTrace": report.machine_trace}
        if campaign_contract is not None:
            from .l3_concurrency_campaign import parse_observation
            try:
                campaign_reports[side] = parse_observation(report.campaign_observation, campaign_contract, side, runner_id)
            except ValueError as exc:
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=side + " campaign observation invalid: " + str(exc))
        if statistical_contract is not None:
            from .l3_statistical_experiment import parse_observation
            try:
                statistical_reports[side] = parse_observation(report.statistical_observation,
                                                              statistical_contract, side, runner_id)
            except ValueError as exc:
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=side + " statistical observation invalid: " + str(exc))
        if specialized_contract is not None:
            from .l3_specialized_experiment import parse_observation
            try:
                specialized_reports[side] = parse_observation(report.specialized_observation,
                                                             specialized_contract, side, runner_id)
            except ValueError as exc:
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=side + " specialized observation invalid: " + str(exc))
        reasons = _logical_checks(report, contract, calibration_only=scoped)
        if reasons:
            if (scoped or statistical_contract is not None or specialized_contract is not None) and "calibration-or-warmup-mismatch" in reasons:
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=side + " experiment calibration/warmup protocol mismatch")
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.FAILED, report.identity,
                                         side + ": " + json.dumps(reasons, separators=(",", ":")))
        platform_summaries = [_metric_summary(report, metric, contract) for metric in contract.metrics]
        summaries.extend(platform_summaries)
        if not scoped and any(not item["accepted"] for item in platform_summaries):
            status = (ValidationStatus.FAILED if any(item["contradicted"] for item in platform_summaries)
                      else ValidationStatus.INCONCLUSIVE)
            return ValidationLayerResult(ValidationLevel.L3, status,
                                         report.identity if status is ValidationStatus.FAILED else "",
                                         json.dumps({"side": side, "rawSampleSummary": platform_summaries}, sort_keys=True))
        binary = Path(command[0]) if Path(command[0]).is_file() else Path(str(shutil.which(command[0])))
        if trace_contract is not None and _file_digest(binary) != trace_contract[side + "Region"]["observerBinaryDigest"]:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail=side + " observer binary digest differs from attribution contract")
        reports.append({"side": side, "report": report.identity, "runnerId": runner_id,
                        "environment": report.environment,
                        "runnerCommand": _digest(list(command)), "runnerBinary": _file_digest(binary)})
    if scoped and any(not item["accepted"] for item in summaries):
        status = (ValidationStatus.FAILED if any(item["contradicted"] for item in summaries)
                  else ValidationStatus.INCONCLUSIVE)
        detail = {"reasonCodes": ["l3.performance.trend-contradicted" if status is ValidationStatus.FAILED
                                  else "l3.performance.trend-unresolved"],
                  "rawSampleSummary": summaries, "executionBindings": execution_bindings,
                  "platformReports": report_bodies}
        return ValidationLayerResult(ValidationLevel.L3, status,
                                     _digest(detail) if status is ValidationStatus.FAILED else "",
                                     json.dumps(detail, sort_keys=True))
    trace_identities = {}
    campaign_result = None
    statistical_result = None
    specialized_result = None
    if trace_contract is not None:
        from .l3_attributed_traces import compare_traces
        try:
            reasons, trace_identities = compare_traces(trace_reports["source"], trace_reports["target"], trace_contract)
        except ValueError as exc:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="L3 attributed trace invalid: " + str(exc))
        if reasons:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.FAILED,
                                         _digest({"contract": contract.identity, "traces": trace_identities, "reasons": reasons}),
                                         json.dumps({"attributedTraceMismatch": reasons, "traceIdentities": trace_identities}, sort_keys=True))
    if campaign_contract is not None:
        from .l3_concurrency_campaign import evaluate_campaign
        campaign_result = evaluate_campaign(campaign_contract, campaign_reports["source"], campaign_reports["target"])
        if campaign_result["status"] != "verified":
            status = (ValidationStatus.FAILED if campaign_result["status"] == "failed" else ValidationStatus.INCONCLUSIVE)
            return ValidationLayerResult(ValidationLevel.L3, status,
                                         campaign_result["resultIdentity"] if status is ValidationStatus.FAILED else "",
                                         json.dumps(campaign_result, sort_keys=True))
    if statistical_contract is not None:
        from .l3_statistical_experiment import evaluate_experiment
        statistical_result = evaluate_experiment(statistical_contract, statistical_reports["source"],
                                                  statistical_reports["target"])
        if statistical_result["status"] != "verified":
            status = ValidationStatus.FAILED if statistical_result["status"] == "failed" else ValidationStatus.INCONCLUSIVE
            return ValidationLayerResult(ValidationLevel.L3, status,
                                         statistical_result["resultIdentity"] if status is ValidationStatus.FAILED else "",
                                         json.dumps(statistical_result, sort_keys=True))
    if specialized_contract is not None:
        from .l3_specialized_experiment import evaluate_experiment
        specialized_result = evaluate_experiment(specialized_contract, specialized_reports["source"],
                                                  specialized_reports["target"])
        if specialized_result["status"] != "verified":
            status = ValidationStatus.FAILED if specialized_result["status"] == "failed" else ValidationStatus.INCONCLUSIVE
            return ValidationLayerResult(ValidationLevel.L3, status,
                                         specialized_result["resultIdentity"] if status is ValidationStatus.FAILED else "",
                                         json.dumps(specialized_result, sort_keys=True))
    fragment_closure = None
    if contract.requirement_identity:
        from .l3_evidence_closure import close_fragment, identity as closure_identity
        try:
            from .l3_intent_requirements import parse_l3_intent_profile
            profile = parse_l3_intent_profile(kwargs.get("l3_intent_profile"),
                                             fragment_id=requirement["fragmentId"])
            if (profile.profile_identity != contract.intent_profile_identity or
                    not set(profile.not_claimed_properties) <= set(contract.known_non_equivalences)):
                raise ValueError("L3 intent limitations are missing from approved contract")
            artifact_id = getattr(artifact, "identity", None)
            source_artifact_id = getattr(kwargs.get("source_program_artifact"), "artifact_digest", None)
            target_artifact_id = getattr(kwargs.get("target_program_artifact"), "artifact_digest", None)
            for name, value in (("translation artifact", artifact_id), ("source artifact", source_artifact_id),
                                ("target artifact", target_artifact_id)):
                if not isinstance(value, str) or not _SHA256.fullmatch(value):
                    raise ValueError(name + " identity unavailable")
            scope = (CLAIM_SCOPE if scoped else
                     "target_experiment_diagnostic" if l2_scope == "approved_functional_relation"
                     else "architectural_intent")
            report_ids = {x["side"]: x["report"] for x in reports}
            environment_ids = {x["side"]: closure_identity(x["environment"]) for x in reports}
            execution_id = closure_identity({"programId": requirement["programId"], "reports": report_ids,
                                             "runners": reports, "executionBindings": execution_bindings,
                                             "sourceArtifact": source_artifact_id,
                                             "targetArtifact": target_artifact_id})
            comparison = {
                "access_pattern": (trace_identities or {"logicalAccesses": report_ids})
                                  if contract.required_access_pattern else None,
                "control_flow": (trace_identities or {"controlFlow": report_ids})
                                if contract.required_control_flow else None,
                "synchronization": (campaign_result or {"syncObservations": report_ids})
                                   if contract.required_sync_semantics else None,
                "performance_trend": statistical_result or (summaries if contract.metrics else None),
                "side_channel_speculation": specialized_result,
            }
            dimensions = []
            for prop in properties:
                evidence = comparison.get(prop["dimension"])
                if evidence is None:
                    continue  # Missing required property closes as inconclusive.
                payload = {"schemaVersion": "riscv2x86.l3-dimension-result.v1",
                           "fragmentId": requirement["fragmentId"], "programId": requirement["programId"],
                           "propertyId": prop["propertyId"], "dimension": prop["dimension"], "unit": prop["unit"],
                           "status": "verified", "claimScope": scope,
                           "requirementIdentity": requirement["requirementIdentity"],
                           "profileIdentity": contract.intent_profile_identity,
                           "contractIdentity": contract.identity, "translationArtifactIdentity": artifact_id,
                           "sourceArtifactIdentity": source_artifact_id,
                           "targetArtifactIdentity": target_artifact_id,
                           "sourceReportIdentity": report_ids["source"],
                           "targetReportIdentity": report_ids["target"],
                           "sourceEnvironmentIdentity": environment_ids["source"],
                           "targetEnvironmentIdentity": environment_ids["target"],
                           "executionIdentity": execution_id,
                           "comparisonEvidenceIdentity": closure_identity({"property": prop, "comparison": evidence,
                               "source": report_ids["source"], "target": report_ids["target"]}),
                           "l0EvidenceIdentity": prior[0].evidence_identity,
                           "l1EvidenceIdentity": prior[1].evidence_identity,
                           "l2EvidenceIdentity": prior[2].evidence_identity, "l2ClaimScope": l2_scope,
                           "declaredLimitations": list(profile.not_claimed_properties),
                           "uncoveredEffects": [], "reasonCodes": []}
                dimensions.append(dict(payload, resultIdentity=closure_identity(payload)))
            fragment_closure = close_fragment(requirement, dimensions, claim_scope=scope)
            if fragment_closure["status"] != "verified":
                return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                             detail=json.dumps({"reasonCode": "l3.closure.required-property-missing",
                                                                "fragmentResult": fragment_closure}, sort_keys=True))
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.INCONCLUSIVE,
                                         detail="l3.closure.evidence-unavailable: " + str(exc))
    evidence = _digest({"schemaVersion": EXPERIMENT_RUNNER_SCHEMA, "baseEvidence": base.evidence_identity,
                        "contractIdentity": contract.identity, "contractDigest": config.contract_digest,
                        "intentProfileIdentity": contract.intent_profile_identity,
                        "requirementIdentity": contract.requirement_identity,
                        "executionBindings": execution_bindings,
                        "reports": reports, "statistics": summaries, "traceIdentities": trace_identities,
                        "attributionVerifierBinary": verifier_digest if trace_contract is not None else "",
                        "campaignResultIdentity": campaign_result["resultIdentity"] if campaign_result else "",
                        "statisticalResultIdentity": statistical_result["resultIdentity"] if statistical_result else "",
                        "specializedResultIdentity": specialized_result["resultIdentity"] if specialized_result else "",
                        "specializedMechanismRegistryIdentity": _digest(config.specialized_mechanism_registry)
                        if specialized_result else "",
                        "knownNonEquivalences": contract.known_non_equivalences,
                        "fragmentResultIdentity": fragment_closure["resultIdentity"] if fragment_closure else ""})
    detail = json.dumps({
        "conclusion": ("declared per-platform performance trends satisfy the experiment contract" if scoped else
                       "logical access/control-flow intent and per-platform statistical conclusions satisfy the experiment contract"),
        "executionBindings": execution_bindings,
        "statisticalSummary": summaries, "traceIdentities": trace_identities,
        "campaignResult": campaign_result,
        "statisticalResult": statistical_result,
        "specializedResult": specialized_result,
        "environments": [item["environment"] for item in reports],
        "knownNonEquivalences": contract.known_non_equivalences,
        "fragmentResult": fragment_closure,
        "platformReports": report_bodies if fragment_closure else None,
    }, sort_keys=True)
    return ValidationLayerResult(ValidationLevel.L3, ValidationStatus.VERIFIED, evidence, detail)


def build_l3_experiment_validator(config: ExperimentRunnerConfig):
    def validate(**kwargs: object) -> ValidationLayerResult:
        return run_l3_experiment_validation(config, **kwargs)
    return validate
