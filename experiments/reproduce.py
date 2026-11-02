"""Synthetic cost reproduction, not hardware benchmarking. No network calls."""
import argparse
import csv
from dataclasses import asdict,replace
from datetime import datetime,timezone
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import statistics
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from secure_ram.controller import Costs
from secure_ram.experiments import run_trace
from secure_ram.research_validation import canonical_trace,execute_pair_member

SEEDS=(7,19,41,53,67,79,97,109,127,149)

def stats(xs):
    n=len(xs);mean=statistics.mean(xs);sd=statistics.stdev(xs) if n>1 else 0
    assert n==10, "This frozen protocol uses ten seeds and t critical for 9 df"
    half=2.2621571627409915*sd/n**.5
    return {'n':n,'mean':mean,'sample_sd':sd,'min':min(xs),'max':max(xs),
            't95_mean_interval':[mean-half,mean+half] if half is not None else None,
            'median':statistics.median(xs)}

def run(out):
    if out.exists():raise FileExistsError('Use a new output directory; existing evidence is immutable')
    out.mkdir(parents=True)
    # First reproduce all 18 original sensitivity rows with identical settings.
    original=json.loads((ROOT/'results/historical/sensitivity.json').read_text())
    reproduced=[]
    for row in original:
        fresh=run_trace(row['mode'],'ordinary_heavy',row['seed'],costs=replace(Costs(),crypto=row['crypto_cost']),rotation=row['rotation_interval'])
        reproduced.append(dict(crypto_cost=row['crypto_cost'],**fresh))
    assert reproduced==original,'Original sensitivity calculations changed'
    orig_pairs={}
    for row in reproduced:orig_pairs.setdefault((row['crypto_cost'],row['rotation_interval']),{})[row['mode']]=row['cycles']
    original_savings=[{'crypto_weight':c,'rotation_interval':r,'saving_percent':100*(1-p['adaptive']/p['full'])} for (c,r),p in orig_pairs.items()]
    print('Original 18 sensitivity rows reproduced',flush=True)
    # No policy thresholds, costs, workload distributions or simulator code changed.
    per_seed=[]
    for seed in SEEDS:
        for crypto in (3,12,36):
            for rotation in (4,16,64):
                costs={m:run_trace(m,'ordinary_heavy',seed,costs=replace(Costs(),crypto=crypto),rotation=rotation)['cycles'] for m in ('normal','full','static_tier','adaptive')}
                per_seed.append({'seed':seed,'crypto_weight':crypto,'rotation_interval':rotation,**costs,
                                 'adaptive_saving_vs_full_percent':100*(1-costs['adaptive']/costs['full']),
                                 'adaptive_overhead_vs_static_percent':100*(costs['adaptive']/costs['static_tier']-1)})
        print(f'Sensitivity seed {seed} complete',flush=True)
    primary=[]
    for workload in ('ordinary_heavy','probing'):
        for seed in SEEDS:
            trace=canonical_trace(workload,seed)
            pair={}
            for mode in ('static_tier','adaptive'):
                result,_=execute_pair_member(mode,trace)
                assert result['final_contents_match_oracle']
                primary.append(result);pair[mode]=result
            assert pair['static_tier']['trace_sha256']==pair['adaptive']['trace_sha256']
        print(f'Paired content-checked workload {workload} complete',flush=True)
    grouped=[]
    for crypto in (3,12,36):
        for rotation in (4,16,64):
            rows=[r for r in per_seed if r['crypto_weight']==crypto and r['rotation_interval']==rotation]
            grouped.append({'crypto_weight':crypto,'rotation_interval':rotation,'saving_vs_full':stats([r['adaptive_saving_vs_full_percent'] for r in rows]),'adaptive_minus_static':stats([r['adaptive']-r['static_tier'] for r in rows])})
    comparisons=[]
    for workload in ('ordinary_heavy','probing'):
        by_seed={s:{r['mode']:r['costs']['total']['cycles'] for r in primary if r['seed']==s and r['workload']==workload} for s in SEEDS}
        diffs=[r['adaptive']-r['static_tier'] for r in by_seed.values()]
        comparisons.append({'workload':workload,'static_total':stats([r['static_tier'] for r in by_seed.values()]),'adaptive_total':stats([r['adaptive'] for r in by_seed.values()]),'paired_difference':stats(diffs),'mean_paired_overhead_percent':stats([100*(r['adaptive']/r['static_tier']-1) for r in by_seed.values()]),'ratio_of_means_overhead_percent':100*(sum(r['adaptive'] for r in by_seed.values())/sum(r['static_tier'] for r in by_seed.values())-1)})
    report={'source':'new local executions of unchanged hardened simulator','seeds':list(SEEDS),'default_weights':asdict(Costs()),'original_sensitivity_rows_exactly_reproduced':len(reproduced),'original_seed7_savings':original_savings,'original_seed7_range':[min(r['saving_percent'] for r in original_savings),max(r['saving_percent'] for r in original_savings)],'sensitivity':grouped,'primary':comparisons,'uncertainty':'Student-t interval for mean across independent pseudorandom workload seeds, n=10, sample SD n-1. Normality is an approximation; synthetic traces are not a population sample. Configurations are sensitivity axes, not random replicates; no CI across configurations. No hypothesis test or superiority claim. Zero-SD paired benign cost is a deterministic accounting effect.','hardware_claims':False}
    (out/'summary.json').write_text(json.dumps(report,indent=2)+'\n')
    (out/'primary_runs.json').write_text(json.dumps(primary,indent=2)+'\n')
    with (out/'per_seed_sensitivity.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(per_seed[0]));writer.writeheader();writer.writerows(per_seed)
    (out/'original_sensitivity_reproduced.json').write_text(json.dumps(reproduced,indent=2)+'\n')
    sources={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'secure_ram/controller.py',ROOT/'secure_ram/experiments.py',ROOT/'secure_ram/research_validation.py',Path(__file__)]}
    env={'executed_at':datetime.now(timezone.utc).isoformat(),'python':sys.version,'platform':platform.platform(),'packages':{n:importlib.metadata.version(n) for n in ('cryptography','numpy','scipy','matplotlib')},'source_sha256':sources,'seeds':list(SEEDS),'operations':600,'page_count':64,'page_size':4096,'capacity':65,'default_costs':asdict(Costs()),'workload':'original ordinary_heavy sensitivity and paired ordinary_heavy/probing traces; unchanged RNG draw order','command':'python experiments/reproduce.py --output NEW_DIRECTORY','no_api_calls':True}
    (out/'manifest.json').write_text(json.dumps(env,indent=2)+'\n')
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig,ax=plt.subplots(figsize=(8,4.8))
    for crypto in (3,12,36):
        g=[r for r in grouped if r['crypto_weight']==crypto]
        means=[r['saving_vs_full']['mean'] for r in g]
        lo=[m-r['saving_vs_full']['t95_mean_interval'][0] for m,r in zip(means,g)]
        hi=[r['saving_vs_full']['t95_mean_interval'][1]-m for m,r in zip(means,g)]
        ax.errorbar([str(r['rotation_interval']) for r in g],means,yerr=[lo,hi],marker='o',capsize=4,label=f'Crypto weight {crypto}')
    ax.set_xlabel('L3 renewal interval (successful accesses)');ax.set_ylabel('Adaptive modeled saving vs Full (%)');ax.set_title('Synthetic ordinary-heavy workload; 10 seeds; mean and t 95% CI');ax.legend();ax.grid(alpha=.2);fig.tight_layout();fig.savefig(out/'sensitivity.png',dpi=180);plt.close(fig)
    print(json.dumps({'original_seed7_range':report['original_seed7_range'],'primary':comparisons},indent=2),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();run(args.output)
