import unittest
from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

from secure_ram.controller import Controller, PageUnavailable, TransactionFailure, IntegrityViolation
from secure_ram.hardening_validation import EncryptionTrace, WRITE_STAGES, write_case, allocation_case, fail
from secure_ram.research_validation import FaultDict, InjectedFault


class HardeningTests(unittest.TestCase):
    def make(self, level=2, **kwargs):
        c=Controller(mode='static_tier',page_size=128,capacity=2,**kwargs)
        pid=c.allocate(sensitivity=level,data=b'OLD')
        return c,pid

    def test_repeated_write_fault_matrix_direct_nonce_observation(self):
        for level in (1,2,3):
            for stage in WRITE_STAGES:
                with self.subTest(level=level,stage=stage):
                    r=write_case(level,stage)
                    self.assertEqual(len(r['observations']),3)
                    self.assertTrue(r['retry_readable'])
                    self.assertFalse(r['crypto']['reused_for_distinct_plaintexts'])
                    self.assertEqual(r['crypto']['completed_encryptions'],r['crypto']['unique_key_nonce_pairs'])
                    published=stage=='publication_after'
                    for i,o in enumerate(r['observations']):
                        self.assertTrue(o['readable'])
                        self.assertEqual(o['new_published'],published)
                        self.assertEqual(o['version'],i+1 if published else 0)
                        self.assertEqual(o['contents'],f'F{i:02}' if published else 'OLD')
                        self.assertEqual(o['old_bytes_restored'],not published)
                    self.assertEqual(r['final_version'],4 if published else 1)
                    counters=r['hardening']['counters']
                    self.assertEqual(counters['write_attempts'],4)
                    self.assertEqual(counters.get('write_retries',0),0 if published else 3)
                    self.assertEqual(counters['writes_committed'],4 if published else 1)
                    self.assertEqual(counters['encryptions_completed'],r['crypto']['completed_encryptions'])
                    if published:
                        self.assertTrue(all(e['outcome']=='COMMITTED' for e in r['exceptions']))
                    if level==1:
                        calls=r['crypto']['calls']
                        for a,b in zip(calls,calls[1:]):
                            self.assertLess(a['ctr_last_block'],b['ctr_first_block'])

    def test_nonce_retry_guarantees_using_legacy_observation_api(self):
        # Deliberately uses only observation fields available for both versions.
        for level in (1,2,3):
            for stage in WRITE_STAGES:
                with self.subTest(level=level,stage=stage):
                    r=write_case(level,stage)
                    self.assertFalse(r['crypto']['reused_for_distinct_plaintexts'])
                    self.assertTrue(r['retry_readable'])
                    if stage!='publication_after':
                        self.assertTrue(all(o['contents']=='OLD' and o['old_bytes_restored']
                                            for o in r['observations']))

    def test_allocation_preparation_ownership_and_commit_outcome(self):
        for level in (1,2,3):
            for stage in ('key_after','encode_after','storage_before','storage_after','publication_before','publication_after'):
                with self.subTest(level=level,stage=stage):
                    c,r=allocation_case(level,stage)
                    self.assertFalse(r['unreferenced_active_keys'])
                    self.assertFalse(r['unpublished_data'])
                    self.assertEqual(r['published'],stage=='publication_after')
                    if r['published']:
                        self.assertEqual(r['exception']['outcome'],'COMMITTED')
                        self.assertEqual(r['exception']['page_id'],0)
                        self.assertEqual(c.read(0,length=7),b'private')
                    else:
                        pid=c.allocate(sensitivity=level,data=b'retry')
                        self.assertEqual(pid,1)
                        self.assertEqual(c.read(pid,length=5),b'retry')

    def test_all_level_migrations_repeated_abort_then_retry(self):
        for source in range(4):
            for dest in range(4):
                with self.subTest(source=source,dest=dest):
                    c,pid=self.make(source);old=c.pages[pid];raw=c.ram[old.slot]
                    for _ in range(3):
                        c.pages=FaultDict(c.pages,pid)
                        with self.assertRaises(InjectedFault): c._migrate(old,dest,'fault')
                        self.assertIs(c.pages[pid],old)
                        self.assertEqual(c.ram[old.slot],raw)
                        self.assertEqual(c.read(pid,length=3),b'OLD')
                        self.assertTrue(all(v['status']=='ABORTED' for k,v in c.key_registry.items() if k!=old.key_id))
                        self.assertTrue(all(not any(v) for k,v in c.ram.items() if k!=old.slot))
                    c._migrate(old,dest,'retry')
                    self.assertEqual(c.pages[pid].level,dest)
                    self.assertEqual(c.pages[pid].epoch,1)
                    self.assertEqual(c.read(pid,length=3),b'OLD')
                    self.assertIsNone(old.key)

    def test_pending_blocks_all_resource_use_then_recovers(self):
        c,pid=self.make();old=c.pages[pid]
        c.pages=FaultDict(c.pages,pid,after=True)
        with self.assertRaises(TransactionFailure) as caught: c._migrate(old,3,'fault')
        self.assertEqual(caught.exception.outcome,'COMMITTED_CLEANUP_PENDING')
        new=c.pages[pid]
        self.assertEqual(c.key_registry[old.key_id]['status'],'RETIRE_PENDING')
        for op in (lambda:c.read(pid),lambda:c.write(pid,b'x'),lambda:c.allocate(),
                   lambda:c.release(pid),lambda:c.advance(),lambda:c.set_context(pid,1),c._slot):
            with self.subTest(op=op):
                with self.assertRaises(PageUnavailable):op()
        self.assertIs(c.pages[pid],new)
        self.assertTrue(any(c.raw_dump()[old.slot])) # physical view is NOT suppressed
        self.assertTrue(c.retry_cleanup())
        self.assertFalse(c.retry_cleanup())
        self.assertEqual(c.read(pid,length=3),b'OLD')
        self.assertTrue(all(x==0 for x in c.ram[old.slot]))
        self.assertIsNone(old.key)
        self.assertEqual(c.metrics['remaps'],1)

    def test_persistent_cleanup_fault_exhausts_bounded_retries(self):
        c,pid=self.make();old=c.pages[pid]
        with patch.object(c,'_retire_key',fail):
            with self.assertRaises(TransactionFailure):c._migrate(old,3,'fault')
            for _ in range(3):
                with self.assertRaises(TransactionFailure) as caught:c.retry_cleanup()
                self.assertEqual(caught.exception.outcome,'COMMITTED_CLEANUP_PENDING')
            with self.assertRaises(PageUnavailable):c.retry_cleanup()
        with self.assertRaises(PageUnavailable):c.read(pid)
        self.assertEqual(c.pages[pid].epoch,1)
        self.assertEqual(c.hardening_summary()['pending_retries'],3)

    def test_retirement_after_side_effect_is_idempotent_on_retry(self):
        c,pid=self.make();old=c.pages[pid];retire=c._retire_key
        def after(p):
            retire(p);raise InjectedFault('after retirement')
        with patch.object(c,'_retire_key',after):
            with self.assertRaises(TransactionFailure):c._migrate(old,3,'fault')
        self.assertTrue(c.retry_cleanup())
        self.assertEqual(c.metrics['keys_retired'],1)
        self.assertEqual(c.metrics['remaps'],1)
        self.assertEqual(c.read(pid,length=3),b'OLD')

    def test_failed_prepublication_scrub_attempts_key_cleanup_and_stops(self):
        c,pid=self.make();old=c.pages[pid];dest=1-old.slot
        class FailScrub(dict):
            def __setitem__(self,k,v):
                if k==dest and not any(v): raise InjectedFault('persistent scrub failure')
                super().__setitem__(k,v)
        c.ram=FailScrub(c.ram)
        with self.assertRaises(TransactionFailure) as caught:c._migrate(old,3,'abort',fail_before_commit=True)
        self.assertEqual(caught.exception.outcome,'NOT_PUBLISHED')
        self.assertEqual(len(caught.exception.cleanup_errors),1)
        self.assertIs(c.pages[pid],old)
        self.assertEqual(c.key_registry[2]['status'],'ABORTED')
        self.assertTrue(any(c.ram[dest])) # explicit residual-data limitation
        with self.assertRaises(PageUnavailable):c.read(pid)
        with self.assertRaises(PageUnavailable):c._slot()

    def test_failed_write_restore_fail_stops_with_known_outcome(self):
        for level in (1,2):
            c,pid=self.make(level);old=c.pages[pid];raw=c.ram[old.slot]
            class FailRestore(dict):
                def __setitem__(self,k,v):
                    if v==raw:raise InjectedFault('cannot restore old bytes')
                    super().__setitem__(k,v)
            c.ram=FailRestore(c.ram);c.pages=FaultDict(c.pages,pid)
            with self.assertRaises(TransactionFailure) as caught:c.write(pid,b'BAD')
            self.assertEqual(caught.exception.outcome,'NOT_PUBLISHED')
            self.assertIs(c.pages[pid],old)
            self.assertEqual(c.key_registry[old.key_id]['nonce_high_water'],1)
            with self.assertRaises(PageUnavailable):c.write(pid,b'NEW')
            with self.assertRaises(PageUnavailable):c.read(pid)

    def test_unknown_publication_never_guesses_rollback(self):
        for operation in ('write','migrate'):
            c,pid=self.make();old=c.pages[pid]
            class Unknown(dict):
                def __setitem__(self,k,v):
                    super().__setitem__(k,replace(v))
                    raise InjectedFault('unexpected trusted mapping identity')
            c.pages=Unknown(c.pages)
            with self.assertRaises(TransactionFailure) as caught:
                c.write(pid,b'NEW') if operation=='write' else c._migrate(old,3,'unknown')
            self.assertEqual(caught.exception.outcome,'UNKNOWN')
            self.assertIsNot(c.pages[pid],old)
            with self.assertRaises(PageUnavailable):c.read(pid)
            with self.assertRaises(PageUnavailable):c.retry_cleanup()

    def test_nonce_version_epoch_and_pid_boundaries(self):
        for level in (1,2,3):
            c,pid=self.make(level);p=c.pages[pid]
            c.key_registry[p.key_id]['nonce_high_water']=2**64-2
            c.write(pid,b'END')
            self.assertEqual(c.pages[pid].nonce_sequence,2**64-1)
            self.assertEqual(c.pages[pid].version,1)
            raw=c.ram[p.slot]
            with self.assertRaises(OverflowError):c.write(pid,b'BAD')
            self.assertEqual(c.ram[p.slot],raw)
            self.assertEqual(c.read(pid,length=3),b'END')
            c._migrate(c.pages[pid],level,'renew')
            self.assertEqual(c.pages[pid].nonce_sequence,0)
            c.write(pid,b'NEW')
            self.assertEqual(c.read(pid,length=3),b'NEW')
            c.pages[pid].epoch=2**64-1
            keys=len(c.key_registry)
            with self.assertRaises(OverflowError):c._migrate(c.pages[pid],level,'overflow')
            self.assertEqual(len(c.key_registry),keys)
        c=Controller();c._next_pid=2**64
        with self.assertRaises(ValueError):c.allocate(sensitivity=2)
        self.assertFalse(c.pages);self.assertFalse(c.key_registry)
        with self.assertRaises(ValueError):Controller(page_size=2**36-31)

    def test_library_failure_after_reservation_burns_nonce(self):
        from secure_ram import controller as module
        for level, primitive in ((1,'Cipher'),(2,'AESGCM')):
            c,pid=self.make(level);old=c.pages[pid]
            # Decode must succeed first; inject only inside encode.
            encode=c._encode
            def broken(p,data):
                with patch.object(module,primitive,side_effect=InjectedFault('crypto constructor')):
                    return encode(p,data)
            with patch.object(c,'_encode',broken):
                with self.assertRaises(InjectedFault):c.write(pid,b'BAD')
            self.assertEqual(c.key_registry[old.key_id]['nonce_high_water'],1)
            c.write(pid,b'NEW')
            self.assertEqual(c.pages[pid].nonce_sequence,2)
            self.assertEqual(c.pages[pid].version,1)
            self.assertEqual(c.read(pid,length=3),b'NEW')

    def test_failed_nonce_consumption_store_cannot_reach_crypto(self):
        for after in (False,True):
            c,pid=self.make();key=c.pages[pid].key_id
            c.key_registry[key]=FaultDict(c.key_registry[key],'nonce_high_water',after=after)
            with self.assertRaises(InjectedFault):c.write(pid,b'BAD')
            self.assertEqual(c.security_metrics['encryptions_completed'],1)
            c.write(pid,b'NEW')
            self.assertEqual(c.pages[pid].nonce_sequence,2 if after else 1)
            self.assertEqual(c.read(pid,length=3),b'NEW')

    def test_committed_write_accounting_failure_is_explicit_fail_stop(self):
        for after in (False,True):
            c,pid=self.make();record=c._record
            def broken(*args):
                if after:record(*args)
                raise InjectedFault('write accounting')
            with patch.object(c,'_record',broken):
                with self.assertRaises(TransactionFailure) as caught:c.write(pid,b'NEW')
            self.assertEqual(caught.exception.outcome,'COMMITTED')
            self.assertEqual(c.pages[pid].version,1)
            self.assertEqual(c.security_metrics['writes_committed'],1)
            with self.assertRaises(PageUnavailable):c.write(pid,b'BAD')

    def test_publication_readback_failure_is_unknown_and_stops(self):
        for mapping in ('pages','ram'):
            c,pid=self.make()
            class BadReadback(dict):
                broken=False
                def __setitem__(self,k,v):
                    super().__setitem__(k,v)
                    self.broken=True
                    if mapping=='pages':raise InjectedFault('published then raised')
                def get(self,*args):
                    if self.broken:raise InjectedFault('cannot inspect outcome')
                    return super().get(*args)
            if mapping=='pages':c.pages=BadReadback(c.pages)
            else:
                c.ram=BadReadback(c.ram)
                c.pages=FaultDict(c.pages,pid,after=True)
            with self.assertRaises(TransactionFailure) as caught:c.write(pid,b'NEW')
            self.assertEqual(caught.exception.outcome,'UNKNOWN')
            with self.assertRaises(PageUnavailable):c.read(pid)

    def test_key_abort_cleanup_failure_is_explicit_fail_stop(self):
        c,pid=self.make();old=c.pages[pid];new_key=c._new_key
        def broken(reason):
            key,key_id=new_key(reason)
            c.key_registry[key_id]=FaultDict(c.key_registry[key_id],'status')
            raise InjectedFault('primary generator failure')
        with patch.object(c,'_new_key',broken):
            with self.assertRaises(TransactionFailure) as caught:c._migrate(old,3,'fault')
        self.assertEqual(caught.exception.outcome,'NOT_PUBLISHED')
        self.assertEqual(len(caught.exception.cleanup_errors),1)
        self.assertIs(c.pages[pid],old)
        with self.assertRaises(PageUnavailable):c._slot()

    def test_l3_rotation_after_failed_write_uses_fresh_key(self):
        c,pid=self.make(3,rotation_interval=1);trace=EncryptionTrace(c)
        with patch.object(c,'_encode',trace.encode):
            c.ram=FaultDict(c.ram,c.pages[pid].slot)
            with self.assertRaises(InjectedFault):c.write(pid,b'BAD')
            c.read(pid) # first access; next request rotates before its write
            oldkey=c.pages[pid].key_id
            c.write(pid,b'NEW')
        self.assertNotEqual(c.pages[pid].key_id,oldkey)
        self.assertEqual(c.pages[pid].epoch,1)
        self.assertEqual(c.pages[pid].version,1)
        self.assertFalse(trace.evidence()['reused_for_distinct_plaintexts'])
        self.assertEqual(trace.evidence()['completed_encryptions'],trace.evidence()['unique_key_nonce_pairs'])

    def test_full_trusted_rollback_remains_negative_control(self):
        c,pid=self.make();trace=EncryptionTrace(c)
        page,raw,registry=deepcopy(c.pages[pid]),c.ram[c.pages[pid].slot],deepcopy(c.key_registry)
        with patch.object(c,'_encode',trace.encode):
            c.write(pid,b'AAA')
            c.pages[pid],c.ram[page.slot],c.key_registry=page,raw,registry
            self.assertEqual(c.read(pid,length=3),b'OLD')
            c.write(pid,b'BBB')
        self.assertTrue(trace.evidence()['reused_for_distinct_plaintexts']) # unsupported trusted rollback

if __name__=='__main__':unittest.main()
