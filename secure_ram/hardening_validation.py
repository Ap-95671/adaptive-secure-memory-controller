"""Direct encryption-input observations and synchronous exception probes.

Keys/plaintext equality is checked in memory. Outputs contain no key material.
An explicit --controller-source runs the same probes against a historical file.
"""
from contextlib import ExitStack
from dataclasses import replace
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import traceback
from unittest.mock import patch

from .controller import Controller
from .research_validation import FaultDict, InjectedFault

WRITE_STAGES = ('encoding_before', 'encoding_after', 'memory_before_store',
                'storage_before', 'storage_after', 'publication_before', 'publication_after')

class EncryptionTrace:
    def __init__(self, c):
        self.c, self.calls, self.original = c, [], c._encode

    def encode(self, p, data):
        raw = self.original(p, data)
        if p.level:
            self.calls.append((p.key, self.c._nonce(p), bytes(data), p.key_id, p.epoch, p.version))
        return raw

    def evidence(self):
        pairs = [(r[0], r[1]) for r in self.calls]
        distinct_reuse = any(a[:2] == b[:2] and a[2] != b[2]
                             for i, a in enumerate(self.calls) for b in self.calls[i+1:])
        return dict(completed_encryptions=len(pairs), unique_key_nonce_pairs=len(set(pairs)),
                    reused_for_distinct_plaintexts=distinct_reuse,
                    calls=[dict(key_id=r[3], nonce=int.from_bytes(r[1], 'big'), epoch=r[4],
                                version=r[5], plaintext_sha256=hashlib.sha256(r[2]).hexdigest(),
                                ctr_first_block=int.from_bytes(r[1]+b'\0'*4,'big'),
                                ctr_last_block=int.from_bytes(r[1]+b'\0'*4,'big')+(len(r[2])+15)//16-1)
                           for r in self.calls])

def fail(*args, **kwargs):
    raise InjectedFault('injected before method side effect')

def write_case(level, stage, failures=3, controller=Controller):
    c = controller(mode='static_tier', page_size=128, capacity=2, rotation_interval=1000)
    trace = EncryptionTrace(c)
    exceptions, observations = [], []
    with patch.object(c, '_encode', trace.encode):
        pid = c.allocate(sensitivity=level, data=b'OLD')
        for i in range(failures):
            old = c.pages[pid]
            old_raw = c.ram[old.slot]
            data = f'F{i:02}'.encode()
            with ExitStack() as stack:
                if stage == 'encoding_before':
                    stack.enter_context(patch.object(c, '_encode', fail))
                elif stage == 'encoding_after':
                    def after(p, data):
                        trace.encode(p, data)
                        raise InjectedFault('after completed encryption')
                    stack.enter_context(patch.object(c, '_encode', after))
                elif stage == 'memory_before_store':
                    memory, count = c._memory, [0]
                    def fail_memory():
                        count[0] += 1
                        if count[0] == 2:
                            raise InjectedFault('after encryption before memory charge/store')
                        memory()
                    stack.enter_context(patch.object(c, '_memory', fail_memory))
                elif stage.startswith('storage_'):
                    c.ram = FaultDict(c.ram, old.slot, after=stage.endswith('after'))
                elif stage.startswith('publication_'):
                    c.pages = FaultDict(c.pages, pid, after=stage.endswith('after'))
                try:
                    c.write(pid, data)
                    exceptions.append(dict(type=None, trace=None))
                except Exception as exc:
                    exceptions.append(dict(type=type(exc).__name__, outcome=getattr(exc,'outcome',None), trace=traceback.format_exc()))
            # Restore injection adapters only; do not repair controller data.
            c.ram, c.pages = dict(c.ram), dict(c.pages)
            committed = c.pages[pid] is not old
            try:
                content = c.read(pid, length=3)
                readable = True
            except Exception as exc:
                content = b''; readable = False
                exceptions.append(dict(type=type(exc).__name__, phase='readback', trace=traceback.format_exc()))
            observations.append(dict(new_published=committed, version=c.pages[pid].version,
                                     readable=readable, contents=content.decode(errors='replace'),
                                     old_bytes_restored=c.ram[old.slot] == old_raw))
            if not readable:
                break
        try:
            c.write(pid,b'END')
            retry_readable = c.read(pid,length=3)==b'END'
        except Exception as exc:
            retry_readable = False
            exceptions.append(dict(type=type(exc).__name__,phase='retry',trace=traceback.format_exc()))
    return dict(level=level,stage=stage,requested_failures=failures,observations=observations,
                exceptions=exceptions,retry_readable=retry_readable,final_version=c.pages[pid].version,
                crypto=trace.evidence(),hardening=c.hardening_summary() if hasattr(c,'hardening_summary') else None)

def allocation_case(level, stage, controller=Controller):
    c = controller(mode='static_tier',page_size=128,capacity=2)
    encode,key=c._encode,c._new_key
    destination=c._slot()
    exc_data=None
    with ExitStack() as stack:
        stack.enter_context(patch.object(c,'_slot',return_value=destination))
        if stage=='key_after':
            def key_after(reason):
                key(reason);raise InjectedFault('key registry inserted before caller receives ID')
            stack.enter_context(patch.object(c,'_new_key',key_after))
        elif stage=='encode_after':
            def encode_after(p,data):
                encode(p,data);raise InjectedFault('allocation encrypted')
            stack.enter_context(patch.object(c,'_encode',encode_after))
        elif stage.startswith('storage_'):
            c.ram=FaultDict(c.ram,destination,after=stage.endswith('after'))
        elif stage.startswith('publication_'):
            c.pages=FaultDict(c.pages,0,after=stage.endswith('after'))
        try:
            c.allocate(sensitivity=level,data=b'private')
        except Exception as exc:
            exc_data=dict(type=type(exc).__name__,outcome=getattr(exc,'outcome',None),page_id=getattr(exc,'page_id',None),trace=traceback.format_exc())
    return c, dict(level=level,stage=stage,exception=exc_data,published=0 in c.pages,
                   unreferenced_active_keys=[k for k,v in c.key_registry.items() if v['status']=='ACTIVE'
                                            and k not in {p.key_id for p in c.pages.values()}],
                   unpublished_data=0 not in c.pages and any(c.ram.get(destination,b'')))

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True);parser.add_argument('--controller-source')
    args=parser.parse_args();cls=Controller
    if args.controller_source:
        path=Path(args.controller_source).resolve()
        spec=importlib.util.spec_from_file_location('historical_controller_for_probe',path)
        mod=importlib.util.module_from_spec(spec);sys.modules[spec.name]=mod;spec.loader.exec_module(mod);cls=mod.Controller
    out=Path(args.output);out.mkdir(parents=True,exist_ok=True)
    target=out/'write_matrix.json'
    if target.exists(): raise SystemExit('Refusing to overwrite existing matrix')
    writes=[write_case(level,stage,controller=cls) for level in (1,2,3) for stage in WRITE_STAGES]
    target.write_text(json.dumps(writes,indent=2)+'\n')
    allocations=[allocation_case(level,stage,controller=cls)[1] for level in (1,2,3)
                 for stage in ('key_after','encode_after','storage_before','storage_after','publication_before','publication_after')]
    (out/'allocation_matrix.json').write_text(json.dumps(allocations,indent=2)+'\n')
    print(json.dumps(dict(write_cases=len(writes),reuse_cases=sum(r['crypto']['reused_for_distinct_plaintexts'] for r in writes),
                         retry_readable_cases=sum(r['retry_readable'] for r in writes),allocation_cases=len(allocations)),indent=2))

if __name__=='__main__': main()
