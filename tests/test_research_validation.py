"""Executable specification and explicit boundary characterization tests.

A passing limitation test means the documented limitation reproduced, not that
an exception-safety or cryptographic guarantee passed.
"""
from copy import deepcopy
from unittest.mock import patch
import unittest

from secure_ram.controller import Controller, AccessDenied, IntegrityViolation, PageUnavailable, RiskConfig
from secure_ram.research_validation import (canonical_trace, execute_pair_member, security_response,
    FAULT_EXPECTATIONS, fault_case, nonce_observations)


class StaticTierTests(unittest.TestCase):
    def test_fixed_tiers_no_risk_calls_even_with_extreme_config(self):
        for level in range(4):
            with self.subTest(level=level):
                c = Controller(mode='static_tier',page_size=128,capacity=2,rotation_interval=2,
                               risk_config=RiskConfig(sensitivity_base=(100,100,100,100)))
                with patch.object(c,'_evaluate_risk',side_effect=AssertionError('static risk evaluation')):
                    pid = c.allocate(sensitivity=level,data=b'secret')
                    self.assertEqual(c.pages[pid].level,level)
                    self.assertIsNone(c.page_metadata(pid)['risk_score'])
                    for _ in range(4):
                        with self.assertRaises(AccessDenied): c.read(pid,actor=99)
                        with self.assertRaises(AccessDenied): c.write(pid,b'bad',actor=99)
                    c.set_context(pid,True)
                    c.advance(8)
                    self.assertFalse(c.settle(pid))
                    c.set_context(pid,False)
                    c.write(pid,b'NEW',offset=1)
                    self.assertEqual(c.read(pid,length=6),b'sNEWet')
                    c.read(pid)
                    self.assertEqual(c.pages[pid].level,level)
                    self.assertEqual(c.metrics['risk_operations'],0)
                    self.assertEqual(c.metrics['level_transitions'],0)
                    self.assertEqual(c.metrics['unauthorized_detections'],8)
                    self.assertEqual(c.audit_metrics['key_rotations'],int(level==3))
                    self.assertEqual(sum(e['event']=='context_update' for e in c.events),2)
                    self.assertEqual(sum(e['event']=='access_denied' for e in c.events),8)
                    self.assertFalse(any(e['event']=='risk_evaluation' for e in c.events))

    def test_level_representations_and_integrity(self):
        for level in range(4):
            c=Controller(mode='static_tier',page_size=128)
            pid=c.allocate(sensitivity=level,data=b'secret')
            raw=c.ram[c.pages[pid].slot]
            self.assertEqual(len(raw),128+(16 if level>=2 else 0))
            self.assertEqual(raw==b'secret'.ljust(128,b'\0'),level==0)
            self.assertEqual(c.pages[pid].key is None,level==0)
            c.tamper(pid)
            if level>=2:
                with self.assertRaises(IntegrityViolation): c.read(pid)
                self.assertEqual(c.pages[pid].state,'QUARANTINED')
            else:
                self.assertEqual(c.read(pid,length=6),b'recret')

    def test_rotation_matches_full_for_s3(self):
        summaries=[]
        for mode in ('full','static_tier'):
            c=Controller(mode=mode,page_size=128,capacity=2,rotation_interval=2)
            pid=c.allocate(sensitivity=3,data=b'data')
            old=c.pages[pid]
            for _ in range(5): c.read(pid)
            self.assertEqual(c.pages[pid].epoch,2)
            self.assertEqual(c.pages[pid].transition_count,2)
            self.assertIsNone(old.key)
            self.assertEqual(c.key_registry[old.key_id]['status'],'RETIRED')
            summary=c.summary();summary.pop('mode');summaries.append(summary)
        self.assertEqual(*summaries)

    def test_lifecycle_capacity_handles_and_invalid(self):
        c=Controller(mode='static_tier',page_size=128,capacity=2)
        pid=c.allocate(sensitivity=3,lifetime=2)
        old=c.pages[pid]
        with self.assertRaises(MemoryError): c.allocate()
        c.read(pid)
        with self.assertRaises(PageUnavailable): c.read(pid)
        self.assertEqual(old.state,'RELEASED')
        self.assertIsNone(old.key)
        self.assertFalse(any(c.ram[old.slot]))
        new=c.allocate(sensitivity=2)
        self.assertNotEqual(pid,new)
        c.release(new)
        with self.assertRaises(PageUnavailable): c.read(new)
        self.assertEqual(c.audit_metrics['invalid_requests'],2)

    def test_invalid_input_does_not_mutate(self):
        c=Controller(mode='static_tier',page_size=128)
        pid=c.allocate(sensitivity=1)
        before=deepcopy((c.pages,c.ram,c.metrics,c.events,c.clock))
        for fn in (lambda:c.allocate(sensitivity=True),lambda:c.read(pid,actor=True),
                   lambda:c.write(pid,b'bad',offset=128),lambda:c.set_context(pid,2)):
            with self.assertRaises(ValueError): fn()
            self.assertEqual((c.pages,c.ram,c.metrics,c.events,c.clock),before)

    def test_static_authenticated_replay(self):
        for level in (2,3):
            c=Controller(mode='static_tier',page_size=128)
            pid=c.allocate(sensitivity=level,data=b'old')
            raw=c.ram[c.pages[pid].slot]
            c.write(pid,b'new');c.replay(pid,raw)
            with self.assertRaises(IntegrityViolation): c.read(pid)

    def test_old_frame_replay_after_rotation(self):
        c=Controller(mode='static_tier',page_size=128,rotation_interval=1)
        pid=c.allocate(sensitivity=3,data=b'old')
        raw=c.ram[c.pages[pid].slot]
        c.read(pid);c.read(pid);c.replay(pid,raw)
        with self.assertRaises(IntegrityViolation): c.read(pid)


class ExperimentalSpecificationTests(unittest.TestCase):
    def test_logical_trace_matches_instrumented_original_generator(self):
        # Capture the actual historical generator's attempted requests, independent
        # of the new trace generator; no equivalence inference from counters alone.
        from secure_ram import experiments
        for workload in ('ordinary_heavy','probing'):
            for seed in (7,19,41):
                observed=[]
                class CapturingController(Controller):
                    def read(self,pid,actor=1,offset=0,length=None):
                        observed.append(dict(index=len(observed),page=pid,kind='read',actor=actor,
                                             offset=offset,length=self.page_size-offset if length is None else length))
                        return super().read(pid,actor,offset,length)
                    def write(self,pid,data,actor=1,offset=0):
                        observed.append(dict(index=len(observed),page=pid,kind='write',actor=actor,
                                             offset=offset,data=data.decode()))
                        return super().write(pid,data,actor,offset)
                with patch.object(experiments,'Controller',CapturingController):
                    experiments.run_trace('adaptive',workload,seed)
                self.assertEqual(observed,canonical_trace(workload,seed)['actions'])

    def test_paired_oracle_and_benign_component_difference(self):
        trace=canonical_trace('ordinary_heavy',7)
        static,_=execute_pair_member('static_tier',trace)
        adaptive,_=execute_pair_member('adaptive',trace)
        self.assertEqual(static['trace_sha256'],adaptive['trace_sha256'])
        self.assertEqual(static['costs']['setup'],adaptive['costs']['setup'])
        self.assertEqual(adaptive['costs']['total']['cycles']-static['costs']['total']['cycles'],1800)
        self.assertEqual(static['final_level_distribution'],{'0':52,'1':6,'2':4,'3':2})
        self.assertEqual(static['occupancy_before_request'],adaptive['occupancy_before_request'])
        self.assertEqual(static['counts']['actual_risk_evaluations'],0)
        self.assertEqual(adaptive['counts']['actual_risk_evaluations'],664)
        for name in ('memory','crypto','integrity','metadata','key','mapping','transition'):
            self.assertEqual(static['costs']['total']['operations'][name+'_operations'],
                             adaptive['costs']['total']['operations'][name+'_operations'])

    def test_independent_response_requirement_and_negative_controls(self):
        rows=security_response()
        s,a=rows[:2]
        self.assertEqual([p['after'] for p in s['sequence']],[1,1,1])
        self.assertEqual([p['after'] for p in a['sequence']],[2,2,3])
        self.assertEqual([p['risk'] for p in a['sequence']],[53,68,83])
        self.assertTrue(all(p['denied'] for r in (s,a) for p in r['sequence']))
        self.assertTrue(all(r['contents_preserved_before_tamper'] for r in (s,a)))
        self.assertEqual(s['tamper_outcome'],'silent_corruption')
        self.assertEqual(a['tamper_outcome'],'integrity_rejection_quarantine')
        for r in rows[2:]:
            self.assertGreaterEqual(r['final_level'],2)
            self.assertEqual(r['accepted'],'recret')
            self.assertEqual(r['integrity_violations'],0)


class TransactionBoundaryTests(unittest.TestCase):
    def test_explicit_abort_full_invariants(self):
        r=fault_case('explicit_prepublication_abort')
        self.assertTrue(r['old_identity_preserved'])
        self.assertTrue(r['old_record_unchanged'])
        self.assertTrue(r['active_generation_consistent'])
        self.assertTrue(r['destination_zero'])
        self.assertEqual(r['unreferenced_active_keys'],[])
        self.assertEqual([v['status'] for v in r['staged_key_states'].values()],['ABORTED'])
        self.assertTrue(r['spare_selectable'])
        self.assertEqual(r['spare_count'],1)
        self.assertFalse(r['old_key_reference_cleared'])

    def test_abort_at_full_capacity_can_retry_successfully(self):
        c=Controller(page_size=128,capacity=3)
        pid=c.allocate(sensitivity=2,data=b'safe');c.allocate()
        old=c.pages[pid];oldkey=old.key_id
        for _ in range(2):
            with self.assertRaises(RuntimeError): c._migrate(old,3,'abort',fail_before_commit=True)
            self.assertIs(c.pages[pid],old)
            self.assertEqual(c.read(pid,length=4),b'safe')
            self.assertEqual(sum(r['status']=='ACTIVE' for r in c.key_registry.values()),1)
        c._migrate(old,3,'retry')
        self.assertEqual(c.read(pid,length=4),b'safe')
        self.assertEqual(c.key_registry[oldkey]['status'],'RETIRED')
        self.assertEqual(c.pages[pid].epoch,1)
        self.assertEqual(c.pages[pid].version,0)
        self.assertEqual(c.pages[pid].transition_count,1)

    def test_authenticated_old_verification_no_laundering(self):
        r=fault_case('old_verification')
        self.assertEqual(r['exception'],'IntegrityViolation')
        self.assertFalse(r['new_generation_published'])
        self.assertFalse(r['active_readable'])
        self.assertEqual(r['active_metadata']['state'],'QUARANTINED')
        self.assertFalse(r['staged_key_states'])
        self.assertFalse(r['destination_has_record'])

    def test_early_failures_preserve_valid_generation(self):
        for stage in ('destination_selection','key_generation_before'):
            with self.subTest(stage=stage):
                r=fault_case(stage)
                self.assertTrue(r['old_identity_preserved'])
                self.assertTrue(r['active_generation_consistent'])
                self.assertEqual(r['unreferenced_active_keys'],[])

    def test_generic_prepublication_cleanup_guarantee(self):
        # Corrected assertions replace the historical defect characterization.
        # Original negative outcomes remain in historical_evidence/.
        for stage in ('key_generation_after','replacement_encoding_before','replacement_encoding_after',
                      'staged_storage_before','staged_storage_after','publication_before'):
            with self.subTest(stage=stage):
                r=fault_case(stage)
                self.assertTrue(r['old_identity_preserved'])
                self.assertTrue(r['active_generation_consistent'])
                self.assertEqual(r['unreferenced_active_keys'],[])
                self.assertTrue(all(v['status']=='ABORTED' for v in r['staged_key_states'].values()))
                if stage in ('staged_storage_after','publication_before'):
                    self.assertTrue(r['destination_has_record'])
                    self.assertTrue(r['destination_zero'])

    def test_postpublication_pending_then_cleanup(self):
        for stage in ('publication_after','old_frame_cleanup','old_key_retirement'):
            with self.subTest(stage=stage):
                r=fault_case(stage)
                self.assertTrue(r['new_generation_published'])
                self.assertTrue(r['active_generation_consistent'])
                self.assertEqual(r['unreferenced_active_keys'],[])
                self.assertTrue(r['old_frame_zero'])
                self.assertTrue(r['old_key_reference_cleared'])
                self.assertTrue(r['cleanup_pending_before_retry'])
                self.assertTrue(r['blocked_before_retry'])
                self.assertEqual(r['outcome'],'COMMITTED_CLEANUP_PENDING')

    def test_successful_generation_consistency_and_cleanup(self):
        r=fault_case('successful_replacement')
        self.assertIsNone(r['exception'])
        self.assertTrue(r['new_generation_published'])
        self.assertTrue(r['active_generation_consistent'])
        self.assertTrue(r['old_frame_zero'])
        self.assertTrue(r['old_key_reference_cleared'])
        self.assertEqual(r['key_lifecycle'][1]['status'],'RETIRED')
        self.assertEqual(r['unreferenced_active_keys'],[])


class CryptographicStateTests(unittest.TestCase):
    def test_successful_pairs_counter_bounds_and_failure_boundaries(self):
        for r in nonce_observations():
            if r['scenario']=='successful_serialized_encryptions':
                self.assertEqual(r['encryptions'],r['unique_pairs'])
            elif r['scenario']=='write_failure_retry':
                self.assertTrue(r['old_readable_before_retry'])
                self.assertTrue(r['retry_readable'])
                # Direct input-pair observation, independent of read success.
                self.assertFalse(r['same_key_nonce_distinct_plaintexts'])
            elif r['scenario']=='encrypted_counter_boundary':
                self.assertTrue(r['overflow_rejected'])
                self.assertTrue(r['contents_preserved'])
            elif r['scenario']=='trusted_state_rollback_negative_control':
                self.assertTrue(r['stale_plaintext_accepted'])


if __name__=='__main__':
    unittest.main()
