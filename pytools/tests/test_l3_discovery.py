import unittest
from unittest.mock import patch
from types import SimpleNamespace as NS

from riscv2x86_py import l3_discovery as discovery
from riscv2x86_py.l3_intent_requirements import _hash, classify_l3_requirements
from riscv2x86_py.l3_coverage import summarize_l3_case, merge_l3_coverage


def request(*names):
    items = [dict(finding={'fragment':{'id':name},'sourceDigest':_hash('src'),
                          'translationOutcome':'emitted'},compilerFunctions=[],
                  translationArtifact=dict(proof_identity=_hash(name),
                                           effect_relation_set_identity=_hash('relation')))
             for name in names]
    body = dict(schemaVersion='riscv2x86.l3-intent-producer-request.v1',candidates=items,
                sourceDigest=_hash('src'),producerIdentity=_hash('producer'))
    return dict(body, requestIdentity=_hash(body))


def facts(f, functions):
    name = f['fragment']['id']
    if name == 'missing':
        raise ValueError('incomplete-proof')
    props = [('memory.fragment-access','access_pattern')]
    if name in ('control','sequence'):
        props.insert(0, ('control.fragment-events','control_flow'))
    ob = dict(fragmentId=name,programId=_hash('program'),proofIdentity=_hash(name),
              approvedTargetRelationIdentity=_hash('relation'),obligationIdentity=_hash('basis'))
    if name in ('atomic','sequence','incomplete'):
        props.append(('synchronization.fragment-events','synchronization'))
        ob['synchronizationObligations'] = dict(basisComplete=name!='incomplete',
            reasonCodes=['missing-order'] if name=='incomplete' else [],
            requiredSubproperties=[dict(propertyId='sync.ordering-contract')])
    ob['requiredProperties'] = [dict(propertyId=p,dimension=d,unit='fragment') for p,d in props]
    return ob


def shape(f):
    name = f['fragment']['id']
    atomic = name in ('atomic','sequence','incomplete')
    return NS(pattern_kind=NS(value='atomic' if atomic else 'scalar'),
              memory_shape=NS(reads=name!='register',writes=False,atomic=atomic),
              privileged_shape=NS(present=False))


class Discovery(unittest.TestCase):
    def run_case(self, req):
        with patch.object(discovery,'analyze',facts), patch(
                'riscv2x86_py.l2_semantic_profile.profile_from_finding',shape):
            response = discovery.produce(req)
        findings = []
        for item, profile in zip(req['candidates'], response['profiles']):
            f = dict(item['finding'],l3IntentProfile=profile)
            for decision in response['dispositions']:
                if decision['fragmentId']==profile['fragmentId']:
                    f['l3IntentDisposition']=decision
            findings.append(f)
        manifest=classify_l3_requirements({'findings':findings}).to_dict()
        return summarize_l3_case({'translationEvaluationLink':{'l3Requirements':manifest}},[])

    def test_mixed_no_backend(self):
        c=self.run_case(request('register','memory','control','atomic','sequence','missing'))
        self.assertEqual(c['eligibilityCounts'],dict(eligible=4,not_applicable=1,inconclusive=1))
        self.assertEqual(c['requiredPropertyCounts'],{'memory.fragment-access':4,
            'control.fragment-events':2,'synchronization.fragment-events':2})
        self.assertEqual(c['uninvokedPropertyCounts'],c['requiredPropertyCounts'])
        self.assertEqual(c['counts']['notRun'],4)
        self.assertEqual(c['counts']['attempted'],0)
        self.assertEqual(c['counts']['architecturalIntentVerified'],0)
        b=merge_l3_coverage([{'l3Coverage':c}]*2)
        self.assertEqual(b['classificationReasonCounts']['l3.discovery.prerequisite:incomplete-proof'],2)
        self.assertEqual(b['requiredPropertyCounts']['control.fragment-events'],4)

    def test_missing_sync_preserves_demand(self):
        c=self.run_case(request('incomplete'))
        self.assertEqual(c['counts']['eligibility'],0)
        self.assertEqual(c['requiredPropertyCounts']['synchronization.fragment-events'],1)

    def test_duplicate_and_stale(self):
        with self.assertRaises(ValueError):
            self.run_case(request('a','a'))
        r=request('a')
        r['sourceDigest']=_hash('changed')
        with self.assertRaises(ValueError):
            self.run_case(r)

    def test_substitution(self):
        r=request('memory')
        r['candidates'][0]['translationArtifact']['proof_identity']=_hash('other')
        r['requestIdentity']=_hash({k:v for k,v in r.items() if k!='requestIdentity'})
        c=self.run_case(r)
        self.assertEqual(c['eligibilityCounts'],{'inconclusive':1})
        self.assertFalse(c['requiredPropertyCounts'])

    def test_missing_manifest(self):
        c=summarize_l3_case({'translationEvaluationLink':{'findings':[{'fragmentId':'x'}]}},[])
        self.assertEqual(c['unclassifiedWithoutRequirement'],1)
        self.assertFalse(c['eligibilityCounts'])

    def test_unapproved_actual_analyzer(self):
        response=discovery.produce(request('missing'))
        self.assertFalse(response['profiles'][0]['complete'])
        self.assertTrue(response['dispositions'][0]['reasonCodes'])

    def test_closed_and_terminal_remain_separate(self):
        from riscv2x86_py.closed_program import ISOLATED
        for f in [dict(translationOutcome='needs_route'),
                  dict(translationOutcome='emitted',approvalArtifact={
                      'proofStatus':'approved','orderingProofScope':{'deploymentContract':ISOLATED}})]:
            report={'findings':[f]}
            self.assertIs(discovery.discover(None,None,report),report)

    def test_pinned_real_subprocess(self):
        from riscv2x86_py.l3_implementation_dependencies import implementation_paths
        import sys, subprocess, json, os
        from pathlib import Path
        cmd=[sys.executable,'-m','riscv2x86_py.l3_discovery']
        for path in implementation_paths():
            cmd.extend(['--dependency',path])
        env=dict(os.environ,PYTHONPATH=str(Path(discovery.__file__).resolve().parents[1]))
        def run(argv):
            return subprocess.run(argv, input=json.dumps(request('unapproved')), text=True,
                                  capture_output=True,env=env,timeout=60)
        bad=run(cmd[:-2])
        self.assertNotEqual(bad.returncode,0)
        good=run(cmd)
        self.assertEqual(good.returncode,0,good.stderr)
        self.assertEqual(json.loads(good.stdout)['dispositions'][0]['status'],'prerequisites_missing')
