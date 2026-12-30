"""Per-property evidence for a replayed, single-thread stack RMW window."""
import json

from . import local_rmw_probe as probe
from .l3_atomic_machine import satisfies
from .l3_scoped_policy import INTERFACE_SCOPE, interface_identity, SHA
from .l3_sync_obligations import FAMILY_REQUIRED, validate
from .l3_trace_support import identity, require_json_match

SYNC = 'synchronization.fragment-events'
MEM = 'memory.fragment-access'
CONTROL = 'control.fragment-events'


def require(ok, reason):
    if not ok:
        raise ValueError('L3_LOCAL_SYNC_' + reason)


def ordering(model, source, target):
    """Only decoded ordinary-memory mechanisms, never timing or interleavings."""
    op = model['operation']
    seq = model.get('sequence')
    requested = op['success_ordering']
    require(requested in {'relaxed','acquire','release','acq_rel'}
            and op['atomicity_scope']=='system', 'DOMAIN')
    if seq:
        flags = [source[key][bit] for key in ('lrOrderingBits','scOrderingBits')
                 for bit in ('aq','rl')]
        expected = list(seq['lr_ordering_bits']) + list(seq['sc_ordering_bits'])
        require(len(expected)==4 and all(type(x) is bool for x in flags+expected)
                and flags==expected, 'LRSC_BITS')
        order = ('acq_rel' if flags[0] and flags[3] else 'acquire' if flags[0]
                 else 'release' if flags[3] else 'relaxed')
        require(order==requested and target['mechanism']=='x86-locked-cas-loop'
                and source['operation']==target['operation']==op['rmw_operation']
                and source['memoryWidthBits']==target['width']==op['width_bits'], 'LRSC_PAIR')
        observed = dict(lr=source['lrOrderingBits'],sc=source['scOrderingBits'])
    else:
        require(source['mechanism']=='rv-amo' and satisfies(source,op,'source')
                and satisfies(target,op,'target') and target['ordering']=='ordinary-memory-full-order',
                'AMO_PAIR')
        observed = source['ordering']
    return dict(requested=requested, sourceOrdering=observed, targetMechanism=target['mechanism'],
                targetOrdering='ordinary-memory-full-order', physicalMemoryOrderMeasured=False)


def retry_coverage(attempts):
    """Attempts come from decoded PC paths with calibrated per-step callbacks."""
    require(attempts and all(type(n) is int and n > 0 for n in attempts), 'ATTEMPTS')
    retried = sum(n > 1 for n in attempts)
    return dict(sampleCount=len(attempts), firstAttemptSuccess=len(attempts)-retried,
                retriedSamples=retried, retryEvents=sum(attempts)-len(attempts),
                maxAttempts=max(attempts), failurePathObserved=bool(retried))


def compare(model, reports, req, prior, scope, previous=None):
    """Called after both windows and raw event streams have been reconstructed."""
    ob = model['obligations']
    sync = validate(ob['synchronizationObligations'])
    seq = bool(model.get('sequence'))
    required = {MEM,SYNC,CONTROL} if seq else {MEM,SYNC}
    props = req['requiredProperties']
    require(props==ob['requiredProperties'] and len(props)==len(required)
            and {p['propertyId'] for p in props}==required, 'DIMENSIONS')
    require(sync['mechanismFamily']=='atomic-rmw' and sync['basisComplete']
            and sync['fragmentId']==req['fragmentId'] and sync['proofIdentity']==req['proofIdentity']
            and sync['authorityIdentity']==model['authorityIdentity']
            and sync['effectRelationIdentity']==req['approvedTargetRelationIdentity'], 'BINDING')
    basis = sync['basis']
    proof = basis['lrscFactsIdentity' if seq else 'atomicFactsIdentity']
    require(SHA.fullmatch(proof) and (not seq or basis['sourceMechanism']=='lrsc-sequence'), 'PROOF')
    require_json_match(basis['widthRoles'],model['widthRoles'],'L3_LOCAL_SYNC_WIDTH')
    op = model['operation']
    for key in ('rmw_operation','width_bits','memory_object_identity'):
        require_json_match(basis['operation'][key],op[key],'L3_LOCAL_SYNC_OPERATION')
    require(seq or basis['operation']['success_ordering']==op['success_ordering'], 'ORDER')
    shell = json.loads(prior[2].detail)
    require(scope==INTERFACE_SCOPE and shell['scope']==scope and shell['status']=='verified'
            and shell['fragmentId']==req['fragmentId'] and shell['shellRelationIdentity']
            and shell['checks'] and all(c['status']=='verified' for c in shell['checks'])
            and interface_identity(shell)==prior[2].evidence_identity, 'INTERFACE')
    compiler = dict(scope=scope, evidenceIdentity=prior[2].evidence_identity,
                    shellRelationIdentity=shell['shellRelationIdentity'], checks=shell['checks'])
    memory, paths, machines, outcomes = {}, {}, {}, {}
    for side in ('source','target'):
        report = reports[side]
        window = report['window']
        from .atomic_extrema import EXTREMA_RELATIONS
        from .l3_local_region import BITWISE
        bitwise_retry = (op['rmw_operation'] in BITWISE and
                         window['instruction']['mechanism']=='x86-locked-cas-loop')
        retries = seq or (side=='target' and
                          (op['rmw_operation'] in EXTREMA_RELATIONS or bitwise_retry))
        rows = report['facts']['attempts']
        count = probe.audit(model,report['stdout'])
        require(count>0 and report['result']['completed']==len(rows)==count
                and window['side']==side and window['atomicPC'] in window['pcs']
                and bool(window['retryPCs'])==retries
                and window['windowIdentity']==identity({k:v for k,v in window.items() if k!='windowIdentity'}),
                'WINDOW:'+side)
        for index,row in enumerate(rows):
            require(type(row['sample']) is int and row['sample']==index
                    and type(row['attempts']) is int and row['attempts']>=1
                    and (retries or row['attempts']==1)
                    and type(row['localAddress']) is int and row['localAddress']>0
                    and row['localAddress']%op['alignment_bytes']==0, 'OBSERVATION:'+side)
        trace = report['receipt']['rawTraceDigest']
        require(SHA.fullmatch(trace) and SHA.fullmatch(report['binaryDigest'])
                and set(report['facts']['shapes'])==({'failure','success'} if retries else {'success'}),
                'CAPTURE:'+side)
        memory[side] = dict(trace=trace, relativeOffset=0, widthBits=op['width_bits'],
                            observations=identity(rows), callbackShapes=report['facts']['shapes'])
        machines[side] = dict(binary=report['binaryDigest'], window=window['windowIdentity'],
                              atomicPC=window['atomicPC'], instruction=window['instruction'],
                              trace=trace, completed=count)
        outcomes[side] = dict(samples=count, outputIdentity=identity(report["stdout"]),
                              objectObservations=identity(memory[side]))
        if seq:
            paths[side] = dict(trace=trace, retryPCs=window['retryPCs'],
                               attempts=[r['attempts'] for r in rows])
    order = ordering(model,machines['source']['instruction'],machines['target']['instruction'])
    same = all(reports['source'][k]==reports['target'][k] for k in ('stdout','result'))
    reasons = [] if same else ['L3_LOCAL_DIFFERENTIAL_MISMATCH']
    items = {
        'sync.compiler-contract': compiler,
        'sync.atomic-mechanism': dict(proofIdentity=proof, machines=machines),
        'sync.atomic-outcome': dict(inputs=identity(probe.vectors(model)), sides=outcomes,
                                    objectIdentity=op['memory_object_identity']),
        'sync.ordering-contract': dict(order, proofIdentity=proof, mechanisms=identity(machines)),
    }
    kinds = {p['propertyId']:p['evidenceKinds'] for p in sync['requiredSubproperties']}
    require(set(kinds)==set(items)==FAMILY_REQUIRED['atomic-rmw'], 'SUBPROPERTIES')
    sub = {}
    for key,evidence in items.items():
        failed = key=='sync.atomic-outcome' and not same
        sub[key] = dict(status='failed' if failed else 'verified', evidenceKinds=kinds[key],
                        evidence=evidence, evidenceIdentity=identity(evidence))
    result = {
        SYNC: dict(status='verified' if same else 'failed', reasonCodes=reasons,
                   obligationIdentity=sync['obligationIdentity'], subpropertyResults=sub,
                   physicalMemoryOrderMeasured=False, concurrentLinearizabilityClaimed=False),
        MEM: dict(status='verified', reasonCodes=[], objectIdentity=op['memory_object_identity'],
                  sides=memory),
    }
    if seq:
        result[CONTROL] = dict(status='verified', reasonCodes=[], sides=paths,
                               retryCountEqualityClaimed=False,
                               coverageScope='observed-paths-only',
                               retryCoverage={side: retry_coverage(path['attempts'])
                                              for side, path in paths.items()})
    if previous is not None:
        require_json_match(result, previous.get("comparison"), "L3_LOCAL_SYNC_REPLAY")
    return result,reasons

