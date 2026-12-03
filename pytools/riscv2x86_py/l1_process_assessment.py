"""Finite execution L1: compare declared runs, not universal program proofs."""
POLICY = 'finite-execution-consistency.v1'


def assess(execution):
    """Consume a freshly checked original execution receipt, not approval flags.

    Callers produce/check the receipt using program_l1_execution. No function
    theorem, machine CFG, caller-lifetime proof or whole-program audit is needed.
    """
    comparison = execution['finiteComparison']
    return {'schemaVersion':'riscv2x86.l1-process-assessment.v1', 'policy':POLICY,
        'scope':'declared-finite-cases-program-functional-execution-consistency',
        'l1Status':comparison['status'], 'l1ReasonCodes':comparison['reasonCodes'],
        'boundedProcessObservableStatus':{'verified':'observed-match','failed':'observed-mismatch',
                                          'inconclusive':'execution-unavailable'}[comparison['status']],
        'obligations':[], 'claimConsumption':{'finiteL1':comparison},
        'observationChannels':['exit-code','stdout-exact-bytes','stderr-exact-bytes'],
        'additionalStateObservation':'only-values-exposed-by-the-declared-test-entry',
        'canonicalInstructionCoverageVerified':False,
        'programEquivalenceProved':False, 'programRequirementsComplete':False,
        'semanticApproval':False,'productionAcceptanceComplete':False}
