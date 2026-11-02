"""Isolated research instrumentation; no changes to historical generators.

Run: python -m secure_ram.research_validation --output ../replication_NAME
Refuses an output directory containing primary results. No secret keys exported.
"""
from collections import Counter
from copy import deepcopy
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch
import argparse
import csv
import datetime
import hashlib
import json
import platform
import random
import statistics
import sys

from .controller import Controller, Costs, RiskConfig, AccessDenied, IntegrityViolation, PageUnavailable
from .experiments import WORKLOADS, run_trace, run_workload, attacks, security_experiments

SEEDS = (7, 19, 41)
CONDITIONS = ('ordinary_heavy', 'probing')
COMPONENTS = tuple(asdict(Costs()))


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')


def cost_scope(metrics):
    operations = {name + '_operations': metrics.get(name + '_operations', 0) for name in COMPONENTS}
    weighted = {name + '_operations': operations[name + '_operations'] * getattr(Costs(), name)
                for name in COMPONENTS}
    assert sum(weighted.values()) == metrics.get('cycles', 0)
    return dict(cycles=metrics.get('cycles', 0), operations=operations, weighted_cost=weighted)


class ObservedController(Controller):
    """Observe calls without adding model charges or changing decisions."""
    def __init__(self, **kwargs):
        self.risk_calls = 0
        self.migrations = []
        super().__init__(**kwargs)

    def _evaluate_risk(self, *args, **kwargs):
        self.risk_calls += 1
        return super()._evaluate_risk(*args, **kwargs)

    def _migrate(self, p, level, reason, **kwargs):
        before = self.metrics.copy()
        old_level, old_epoch = p.level, p.epoch
        super()._migrate(p, level, reason, **kwargs)
        self.migrations.append(dict(page=p.pid, tick=self.clock, old_level=old_level,
                                    new_level=level, old_epoch=old_epoch, reason=reason,
                                    cost=cost_scope(self.metrics - before)))


def canonical_trace(workload, seed, operations=600):
    labels = [level for level, count in enumerate(WORKLOADS[workload]) for _ in range(count)]
    rng = random.Random(seed)
    actions = []
    for n in range(operations):
        pid = rng.choice(list(range(len(labels))))
        if workload == 'probing' and n % 5 == 0:
            a = dict(index=n, page=pid, kind='read', actor=99, offset=0, length=4096)
        elif rng.random() < .3:
            a = dict(index=n, page=pid, kind='write', actor=1, offset=32, data=f'value-{n:06}')
        else:
            a = dict(index=n, page=pid, kind='read', actor=1, offset=0, length=64)
        actions.append(a)
    return dict(workload=workload, seed=seed, sensitivities=labels, actions=actions)


def execute_pair_member(mode, trace):
    c = ObservedController(mode=mode, seed=trace['seed'])
    expected = {}
    for i, s in enumerate(trace['sensitivities']):
        data = f'page-{i}'.encode().ljust(c.page_size, b'\0')
        pid = c.allocate(sensitivity=s, data=data)
        assert pid == i
        expected[pid] = data
    setup = c.metrics.copy()
    setup_risk_calls = c.risk_calls
    observations = []
    occupancy = Counter()
    elevated = Counter()
    first_denial = {}
    denied_counts = Counter()
    for a in trace['actions']:
        for p in c.pages.values():
            occupancy[p.level] += 1
            if p.level > p.sensitivity:
                elevated[p.pid] += 1
        pid = a['page']
        before = c.pages[pid].level
        start_migrations = len(c.migrations)
        if a['actor'] != 1:
            first_denial.setdefault(pid, a['index'] + 1)
            denied_counts[pid] += 1
        try:
            if a['kind'] == 'write':
                data = a['data'].encode()
                c.write(pid, data, actor=a['actor'], offset=a['offset'])
                old = expected[pid]
                expected[pid] = old[:a['offset']] + data + old[a['offset'] + len(data):]
            else:
                data = c.read(pid, actor=a['actor'], offset=a['offset'], length=a['length'])
                assert data == expected[pid][a['offset']:a['offset'] + a['length']]
            outcome = 'success'
        except AccessDenied:
            assert a['actor'] != 1
            outcome = 'denied_owner'
        except PageUnavailable:
            outcome = 'invalid_unavailable'
        after = c.pages[pid].level
        migrations = deepcopy(c.migrations[start_migrations:])
        for m in migrations:
            m['denied_events_on_page'] = denied_counts[pid]
            m['ticks_since_first_denial'] = (c.clock - first_denial[pid]
                                            if pid in first_denial else None)
            m['additional_ticks_after_trigger'] = 0
        observations.append(dict(index=a['index'], tick=c.clock, page=pid, outcome=outcome,
                                 level_before=before, level_after=after,
                                 authorized_access_level=after if outcome == 'success' else None,
                                 migrations=migrations))
    final_metrics = c.metrics.copy()
    final_audit = c.audit_metrics.copy()
    final_summary = c.summary()
    # Independent content oracle checked on every read and at end; excluded from run costs.
    for pid, data in expected.items():
        assert c._decode(c.pages[pid]) == data
    promotions = [m for m in c.migrations if m['new_level'] > m['old_level']]
    downgrades = [m for m in c.migrations if m['new_level'] < m['old_level']]
    counts = dict(successful_reads=final_metrics['reads'], successful_writes=final_metrics['writes'],
                  denied_owner_requests=final_metrics['unauthorized_detections'],
                  invalid_unavailable_requests=final_audit['invalid_requests'],
                  charged_risk_events=final_metrics['risk_operations'],
                  actual_risk_evaluations=c.risk_calls, setup_risk_evaluations=setup_risk_calls,
                  promotions=len(promotions), promoted_pages=len({m['page'] for m in promotions}),
                  downgrades=len(downgrades), frame_remappings=final_metrics['remaps'],
                  keys_created=final_audit['keys_created'], keys_retired=final_audit['keys_retired'],
                  l3_rotations=final_audit['key_rotations'], total_generation_transitions=len(c.migrations),
                  protection_level_transitions=final_metrics['level_transitions'])
    levels = {str(i): sum(p.level == i for p in c.pages.values()) for i in range(4)}
    accesses = {str(i): final_metrics[f'level_{i}_accesses'] for i in range(4)}
    result = dict(workload=trace['workload'], seed=trace['seed'], mode=mode,
                  trace_sha256=digest(trace), configuration=dict(page_count=64, page_size=4096,
                  capacity=65, operations=600, sensitivity_counts=WORKLOADS[trace['workload']],
                  rotation_interval=16, cooldown=8),
                  costs=dict(setup=cost_scope(setup), requests=cost_scope(final_metrics - setup),
                             total=cost_scope(final_metrics)),
                  counts=counts, final_level_distribution=levels,
                  occupancy_before_request={str(i): occupancy[i] for i in range(4)},
                  elevated_page_intervals=sum(elevated.values()),
                  elevated_intervals_by_page={str(i): elevated[i] for i in range(64)},
                  authorized_accesses_by_level=accesses,
                  migration_cost_cycles=sum(m['cost']['cycles'] for m in c.migrations),
                  migrations=c.migrations, metrics=dict(final_metrics), audit_metrics=dict(final_audit),
                  historical_summary=final_summary, final_contents_match_oracle=True)
    assert sum(occupancy.values()) == 38400
    assert sum(accesses.values()) + counts['denied_owner_requests'] == 600
    return result, dict(requests=observations, controller_events=c.events)


def paired_analysis(runs):
    pairs = []
    aggregates = []
    for workload in CONDITIONS:
        for seed in SEEDS:
            a, s = [next(r for r in runs if (r['workload'], r['seed'], r['mode']) ==
                         (workload, seed, mode)) for mode in ('adaptive', 'static_tier')]
            assert a['trace_sha256'] == s['trace_sha256']
            comparisons = {}
            for scope in ('total', 'requests'):
                av, sv = a['costs'][scope]['cycles'], s['costs'][scope]['cycles']
                comparisons[scope] = dict(delta_C=av-sv, adaptive_overhead_percent=100*(av-sv)/sv)
            pairs.append(dict(workload=workload, seed=seed, **comparisons))
        summary = dict(workload=workload, policies={})
        for mode in ('static_tier', 'adaptive'):
            rows = [r for r in runs if r['workload'] == workload and r['mode'] == mode]
            summary['policies'][mode] = {scope: dict(mean=statistics.mean(r['costs'][scope]['cycles'] for r in rows),
                 sample_sd=statistics.stdev(r['costs'][scope]['cycles'] for r in rows))
                 for scope in ('setup', 'requests', 'total')}
        summary['paired'] = {}
        for scope in ('total', 'requests'):
            p = [r[scope] for r in pairs if r['workload'] == workload]
            d = [r['delta_C'] for r in p]
            summary['paired'][scope] = dict(mean_delta=statistics.mean(d), sample_sd_delta=statistics.stdev(d),
                mean_seed_overhead_percent=statistics.mean(r['adaptive_overhead_percent'] for r in p),
                ratio_of_means_overhead_percent=100*statistics.mean(d)/summary['policies']['static_tier'][scope]['mean'])
        aggregates.append(summary)
    return dict(pairs=pairs, aggregates=aggregates)


def security_response():
    results = []
    for mode in ('static_tier', 'adaptive'):
        c = ObservedController(mode=mode, page_size=128, capacity=2)
        pid = c.allocate(sensitivity=1, data=b'secret')
        setup = c.metrics['cycles']
        sequence = []
        for n in range(3):
            before = c.pages[pid].level
            try:
                c.read(pid, actor=99)
                raise AssertionError('wrong owner served')
            except AccessDenied:
                pass
            sequence.append(dict(probe=n+1, tick=c.clock, before=before, after=c.pages[pid].level,
                                 risk=c.pages[pid].last_risk, denied=True))
        post_probe_cost = c.metrics['cycles']
        clean = c.read(pid, length=6) == b'secret'
        c.tamper(pid, byte=0)
        try:
            result = c.read(pid, length=6)
            outcome = 'silent_corruption' if result != b'secret' else 'unchanged'
        except IntegrityViolation:
            outcome = 'integrity_rejection_quarantine'
        results.append(dict(mode=mode, scenario='post_promotion_tamper', sequence=sequence,
                            contents_preserved_before_tamper=clean, tamper_outcome=outcome,
                            setup_cycles=setup, three_probes_cycles=post_probe_cost-setup,
                            migrations=c.migrations, events=c.events))
    for initial in (0, 1):
        c = ObservedController(page_size=128, capacity=2)
        pid = c.allocate(sensitivity=initial, data=b'secret')
        c.tamper(pid, byte=0)
        for _ in range(3):
            try:
                c.read(pid, actor=99)
            except AccessDenied:
                pass
        content = c.read(pid, length=6)
        assert c.pages[pid].level >= 2 and content == b'recret'
        results.append(dict(scenario='pre_promotion_corruption_negative_control', initial_level=initial,
                            final_level=c.pages[pid].level, original='secret', accepted='recret',
                            integrity_violations=c.metrics['integrity_violations'], events=c.events))
    return results


class InjectedFault(RuntimeError):
    pass


class FaultDict(dict):
    """One-shot fault either side of a selected dictionary store."""
    def __init__(self, values, key, after=False):
        super().__init__(values)
        self.target, self.after, self.fired = key, after, False

    def __setitem__(self, key, value):
        if key == self.target and not self.fired:
            self.fired = True
            if self.after:
                super().__setitem__(key, value)
            raise InjectedFault('controlled dictionary store fault')
        super().__setitem__(key, value)


FAULT_EXPECTATIONS = {
    'old_verification': (1, 'Reject/quarantine corrupt old record before staging.'),
    'destination_selection': (1, 'Old preserved; no staged resources.'),
    'key_generation_before': (1, 'Old preserved; no staged key.'),
    'key_generation_after': (2, 'Old preserved; generator-side-effect key aborted.'),
    'replacement_encoding_before': (2, 'Old preserved; staged key aborted.'),
    'replacement_encoding_after': (2, 'Old preserved; nonce consumed; staged key aborted.'),
    'staged_storage_before': (2, 'Old preserved; staged key aborted.'),
    'staged_storage_after': (2, 'Old preserved; staged frame zero and key aborted.'),
    'explicit_prepublication_abort': (1, 'Old preserved; staged frame zero and key aborted.'),
    'publication_before': (2, 'Old preserved; staged frame zero and key aborted.'),
    'publication_after': (3, 'Committed cleanup pending; blocked until bounded cleanup succeeds.'),
    'old_frame_cleanup': (3, 'Committed cleanup pending; blocked until bounded cleanup succeeds.'),
    'old_key_retirement': (3, 'Committed cleanup pending; blocked until bounded cleanup succeeds.'),
    'successful_replacement': (1, 'New committed; old frame zero and key retired.'),
}


def fault_case(stage):
    c = Controller(page_size=128, capacity=2)
    pid = c.allocate(sensitivity=2, data=b'committed')
    old = c.pages[pid]
    old_fields = (old.pid, old.slot, old.level, old.key_id, old.epoch, old.version)
    old_key = old.key
    destination = next(iter(set(range(c.capacity)) - {old.slot}))
    raw_old = c.ram[old.slot]
    original_encode, original_key = c._encode, c._new_key
    def fail(*args, **kwargs):
        raise InjectedFault(stage)
    def encode_after(*args, **kwargs):
        original_encode(*args, **kwargs)
        fail()
    def key_after(*args, **kwargs):
        original_key(*args, **kwargs)
        fail()
    fault = None
    if stage == 'old_verification':
        c.tamper(pid)
    elif stage == 'destination_selection':
        fault = patch.object(c, '_slot', fail)
    elif stage.startswith('key_generation'):
        fault = patch.object(c, '_new_key', key_after if stage.endswith('after') else fail)
    elif stage.startswith('replacement_encoding'):
        fault = patch.object(c, '_encode', encode_after if stage.endswith('after') else fail)
    elif stage.startswith('staged_storage'):
        c.ram = FaultDict(c.ram, destination, after=stage.endswith('after'))
    elif stage.startswith('publication_'):
        c.pages = FaultDict(c.pages, pid, after=stage.endswith('after'))
    elif stage == 'old_frame_cleanup':
        c.ram = FaultDict(c.ram, old.slot)
    elif stage == 'old_key_retirement':
        fault = patch.object(c, '_retire_key', fail)
    exc = None
    trace = None
    outcome = None
    try:
        if fault:
            fault.start()
        c._migrate(old, 3, 'fault_test', fail_before_commit=stage == 'explicit_prepublication_abort')
    except (RuntimeError, IntegrityViolation) as e:
        import traceback
        trace = traceback.format_exc()
        exc = type(e).__name__
        outcome = getattr(e, "outcome", "NOT_PUBLISHED")
    finally:
        if fault:
            fault.stop()
    pending_before_retry = c.hardening_summary()["cleanup_pending"]
    pending_state = c.key_lifecycle()
    blocked_before_retry = False
    if pending_before_retry:
        try:
            c.read(pid)
        except PageUnavailable:
            blocked_before_retry = True
        c.retry_cleanup()
    active = c.pages[pid]
    new_active = active is not old
    try:
        readable = c._get(pid).state == 'ACTIVE' and c._decode(active)[:9] == b'committed'
    except (PageUnavailable, IntegrityViolation):
        readable = False
    staged_keys = {k: v for k, v in c.key_lifecycle().items() if k != old_fields[3]}
    active_fields = (active.pid, active.slot, active.level, active.key_id, active.epoch, active.version)
    consistent = readable and (active_fields == (pid, destination, 3, 2, 1, 0) if new_active
                              else active_fields == old_fields and active.key == old_key)
    spare = set(range(c.capacity)) - {p.slot for p in c.pages.values()}
    return dict(stage=stage, contract_category=FAULT_EXPECTATIONS[stage][0],
                exception_trace=trace, outcome=outcome, cleanup_pending_before_retry=pending_before_retry,
                pending_key_states=pending_state, blocked_before_retry=blocked_before_retry,
                expected=FAULT_EXPECTATIONS[stage][1], exception=exc,
                new_generation_published=new_active, active_generation_consistent=consistent,
                old_identity_preserved=active is old, active_readable=readable,
                old_record_unchanged=c.ram[old.slot] == raw_old,
                old_frame_zero=not any(c.ram[old.slot]), old_key_reference_cleared=old.key is None,
                active_metadata=c.page_metadata(pid) if active.state == 'ACTIVE' else dict(state=active.state),
                key_lifecycle=c.key_lifecycle(), staged_key_states=staged_keys,
                destination_has_record=destination in c.ram,
                destination_zero=destination in c.ram and not any(c.ram[destination]),
                spare_count=len(spare), spare_selectable=c._slot() in spare,
                unreferenced_active_keys=[k for k, v in c.key_registry.items() if v['status']=='ACTIVE'
                                         and k not in {p.key_id for p in c.pages.values()}])


def nonce_observations():
    # Values kept in memory for equality assertions; evidence exports only counts/IDs/versions.
    rows = []
    for level in (1, 2, 3):
        c = Controller(mode='static_tier', page_size=128, capacity=2, rotation_interval=2)
        calls = []
        original = c._encode
        def observed(p, data):
            raw = original(p, data)
            calls.append((p.key, c._nonce(p), bytes(data), p.key_id, p.epoch, p.version))
            return raw
        with patch.object(c, '_encode', observed):
            pid = c.allocate(sensitivity=level, data=b'old')
            for v in (b'one', b'two', b'three', b'four'):
                c.write(pid, v)
            c._migrate(c.pages[pid], level, 'nonce_migration')
            c.write(pid, b'five')
        pairs = [(r[0], r[1]) for r in calls]
        assert len(pairs) == len(set(pairs))
        rows.append(dict(scenario='successful_serialized_encryptions', level=level, encryptions=len(calls),
                         unique_pairs=len(set(pairs)), generations=[dict(key_id=r[3],epoch=r[4],version=r[5]) for r in calls]))
    for after in (False, True):
        c = Controller(mode='static_tier', page_size=128, capacity=2)
        pid = c.allocate(sensitivity=2, data=b'old')
        p = c.pages[pid]
        calls = []
        original = c._encode
        def capture(p, data):
            raw = original(p, data)
            calls.append((p.key, c._nonce(p), bytes(data)))
            return raw
        with patch.object(c, '_encode', capture):
            if after:
                c.ram = FaultDict(c.ram, p.slot)  # encryption has completed, store has not
                try:
                    c.write(pid, b'AAA')
                except InjectedFault:
                    pass
            else:
                with patch.object(c, '_encode', side_effect=InjectedFault('before encryption')):
                    try:
                        c.write(pid, b'AAA')
                    except InjectedFault:
                        pass
            old_readable = c.read(pid, length=3) == b'old'
            c.write(pid, b'BBB')
        reused = len(calls) > 1 and calls[0][:2] == calls[1][:2] and calls[0][2] != calls[1][2]
        rows.append(dict(scenario='write_failure_retry', failure_after_encryption=after,
                         old_readable_before_retry=old_readable, encryption_count=len(calls),
                         same_key_nonce_distinct_plaintexts=reused, retry_readable=c.read(pid,length=3)==b'BBB'))
    for level in (2, 3):
        c = Controller(mode='static_tier', page_size=128, capacity=2)
        pid = c.allocate(sensitivity=level, data=b'boundary')
        high = replace(c.pages[pid], version=2**64-2)
        c.ram[high.slot] = c._encode(high, b'boundary'.ljust(128,b'\0'))
        c.pages[pid] = high
        c.write(pid, b'last')
        raw = c.ram[c.pages[pid].slot]
        try:
            c.write(pid, b'overflow')
            rejected = False
        except OverflowError:
            rejected = True
        assert rejected and c.pages[pid].version == 2**64-1 and c.ram[c.pages[pid].slot] == raw
        rows.append(dict(scenario='encrypted_counter_boundary', level=level, final_version=c.pages[pid].version,
                         overflow_rejected=rejected, contents_preserved=c.read(pid,length=4)==b'last'))
    c = Controller(mode='static_tier',page_size=128)
    pid = c.allocate(sensitivity=2,data=b'old')
    old_p, old_record = deepcopy(c.pages[pid]), c.ram[c.pages[pid].slot]
    c.write(pid,b'new')
    c.pages[pid], c.ram[old_p.slot] = old_p, old_record
    accepted = c.read(pid,length=3)==b'old'
    rows.append(dict(scenario='trusted_state_rollback_negative_control', stale_plaintext_accepted=accepted))
    return rows


def compatibility(root, runs):
    records = []
    # Every canonical stored row, without invoking generators that write historical filenames.
    for stored in json.loads((root/'results/benchmark.json').read_text())['runs']:
        actual = run_trace(stored['mode'], stored['workload'], stored['seed'])
        records.append(dict(suite='canonical', mode=stored['mode'], workload=stored['workload'],seed=stored['seed'],
                            equal=actual==stored, differences={k:[stored.get(k),actual.get(k)] for k in stored.keys()|actual.keys()
                                                           if stored.get(k)!=actual.get(k)}))
    for stored in json.loads((root/'results/sensitivity.json').read_text()):
        actual = run_trace(stored['mode'], stored['workload'], stored['seed'],
                           costs=replace(Costs(),crypto=stored['crypto_cost']), rotation=stored['rotation_interval'])
        actual['crypto_cost'] = stored['crypto_cost']
        records.append(dict(suite='sensitivity',mode=stored['mode'],crypto_cost=stored['crypto_cost'],
                            rotation_interval=stored['rotation_interval'],equal=actual==stored))
    for stored in json.loads((root/'results/extended_benchmark.json').read_text())['runs']:
        actual = run_workload(stored['mode'],stored['pattern'],stored['seed'])
        differences = {k:[stored.get(k),actual.get(k)] for k in stored.keys()|actual.keys()
                       if k != 'observed_runtime_ms' and stored.get(k)!=actual.get(k)}
        records.append(dict(suite='extended',mode=stored['mode'],pattern=stored['pattern'],seed=stored['seed'],
                            equal_excluding_runtime=not differences,differences=differences))
    paired = []
    for r in runs:
        legacy = run_trace(r['mode'],r['workload'],r['seed'])
        observed = dict(workload=r['workload'],seed=r['seed'],operations=600,
                        setup_cycles=r['costs']['setup']['cycles'],request_cycles=r['costs']['requests']['cycles'],
                        rotation_interval=16,**r['historical_summary'])
        paired.append(dict(workload=r['workload'],seed=r['seed'],mode=r['mode'],equal=observed==legacy))
    return dict(historical=records,paired_harness_vs_legacy=paired,
                attacks_equal=attacks()==json.loads((root/'results/attacks.json').read_text()),
                security_equal=security_experiments()==json.loads((root/'results/security_traces.json').read_text()))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',required=True)
    args=parser.parse_args()
    out=Path(args.output).resolve()
    if (out/'STATIC_VS_ADAPTIVE_RESULTS.json').exists():
        raise SystemExit('Refusing to overwrite existing validation results; choose a new output directory')
    out.mkdir(parents=True,exist_ok=True)
    root=Path(__file__).resolve().parents[1]
    runs=[]
    for workload in CONDITIONS:
        for seed in SEEDS:
            trace=canonical_trace(workload,seed)
            save(out/f'experimental_results/traces/{workload}_{seed}.json',trace)
            for mode in ('static_tier','adaptive'):
                result, detail=execute_pair_member(mode,trace)
                result['detail_file']=f'experimental_results/observations/{workload}_{seed}_{mode}.json'
                save(out/result['detail_file'],detail)
                runs.append(result)
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    environment=dict(executed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     user_timezone='Asia/Kolkata',python=sys.version,executable=sys.executable,
                     cryptography=cryptography.__version__,openssl=backend.openssl_version_text(),platform=platform.platform(),
                     command=' '.join(sys.argv),source_sha256={str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
                     for directory in ('secure_ram','tests') for p in sorted((root/directory).glob('*.py'))})
    payload=dict(disclosure='Abstract modeled accounting units, not hardware cycles or runtime.',
                 costs=asdict(Costs()),risk_config=asdict(RiskConfig()),environment=environment,runs=runs,
                 analysis=paired_analysis(runs))
    save(out/'STATIC_VS_ADAPTIVE_RESULTS.json',payload)
    flat=[]
    for r in runs:
        row=dict(workload=r['workload'],seed=r['seed'],mode=r['mode'],trace_sha256=r['trace_sha256'],
                 **{k:v for k,v in r['configuration'].items() if k!='sensitivity_counts'},**r['counts'],
                 migration_cost_cycles=r['migration_cost_cycles'],elevated_page_intervals=r['elevated_page_intervals'])
        for scope, v in r['costs'].items():
            row[scope+'_cycles']=v['cycles']
            for name,value in v['operations'].items(): row[f'{scope}_{name}']=value
            for name,value in v['weighted_cost'].items(): row[f'{scope}_cost_{name}']=value
        for name in ('final_level_distribution','occupancy_before_request','authorized_accesses_by_level'):
            row.update({f'{name}_{level}':value for level,value in r[name].items()})
        flat.append(row)
    with (out/'STATIC_VS_ADAPTIVE_RESULTS.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(flat[0]));writer.writeheader();writer.writerows(flat)
    save(out/'security_tests/security_response.json',security_response())
    save(out/'security_tests/fault_matrix.json',[fault_case(stage) for stage in FAULT_EXPECTATIONS])
    save(out/'security_tests/cryptographic_state.json',nonce_observations())
    checks=compatibility(root,runs)
    save(out/'reproducibility/compatibility.json',checks)
    save(out/'reproducibility/environment.json',environment)
    assert all(r.get('equal',r.get('equal_excluding_runtime')) for r in checks['historical'])
    assert all(r['equal'] for r in checks['paired_harness_vs_legacy'])
    assert checks['attacks_equal'] and checks['security_equal']
    print(json.dumps(payload['analysis']['aggregates'],indent=2))
    print('Completed 12 paired runs; 117 legacy performance rows checked; security/fault/nonce evidence saved.')


if __name__=='__main__':
    main()
