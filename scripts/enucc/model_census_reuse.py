#!/usr/bin/env python3
"""Exploratory repository-clustered models of CodeQL alert-positive targets."""
import argparse
import csv
import hashlib
import json
import os
import sqlite3
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import scipy
import statsmodels
import statsmodels.api as sm
import statsmodels.formula.api as smf

THROUGH = 82532
EXPECTED = Counter(flagged=6986, no_mapped_alert=241230,
                   unresolved=5652, flagged_context_unresolved=58)
GROUP_COUNTS = {'A': (229877, 6406), 'B': (16601, 510),
                'C': (1671, 70), 'D': (67, 0)}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def load_snapshot(root):
    plan = root / 'codeql_plan.sqlite'
    digest = sha(plan)
    validated = read_json(root / 'cwe_snapshot_82532/findings_validation.json')
    require(validated['status'] == 'passed' and validated['through'] == THROUGH,
            'Expected validated fixed snapshot')
    require(validated['plan_sha256'] == digest, 'Plan checksum mismatch')
    require(Counter(validated['target_outcomes']) == EXPECTED, 'Snapshot differs')
    with sqlite3.connect(plan.resolve().as_uri() + '?mode=ro', uri=True) as db:
        rows = db.execute('''SELECT t.entry_sha,t.reuse_group,t.repositories,
            t.source_rowid,t.entry_name,t.entry_size,t.group_id,c.repository
            FROM targets t JOIN contexts c ON c.id=t.group_id
            WHERE t.group_id BETWEEN 1 AND ?''', (THROUGH,))
        planned = {r[0]: r[1:] for r in rows}
    require(len(planned) == sum(EXPECTED.values()), 'Plan target count mismatch')
    paths = [root/'codeql_pilot_v2/summary.json'] + list((root/'codeql_census').glob('batch_*/summary.json'))
    batches = []
    for path in paths:
        s = read_json(path)
        first, last = s['context_range']
        if first <= THROUGH:
            require(last <= THROUGH, 'Snapshot boundary cuts batch')
            batches.append((first, last, path, s))
    seen, totals, records, provenance = set(), Counter(), [], []
    next_id = 1
    config = validated['configuration']
    for first, last, path, s in sorted(batches):
        require(first == next_id and last >= first, 'Gap/overlap in context ranges')
        next_id = last + 1
        e = read_json(path.parent/'experiment.json')
        require(e['start'] == first and e['count'] == last-first+1 == s['contexts'], 'Batch range mismatch')
        require({k:v for k,v in e.items() if k not in ('start','count')} == config, 'Configuration mismatch')
        target_csv = path.parent/'target_summary.csv'
        checksum = sha(target_csv)
        require(checksum == s['target_summary_sha256'], 'CSV checksum mismatch')
        batch_counts = Counter()
        with target_csv.open(newline='', encoding='utf-8') as f:
            for r in csv.DictReader(f):
                h, status = r['entry_sha'], r['status']
                require(h not in seen and h in planned, 'Duplicate or unexpected target')
                seen.add(h)
                group, repos, rid, name, size, gid, repository = planned[h]
                require(tuple('' if x is None else str(x) for x in (group,repos,rid,name)) == (r['reuse_group'],r['repositories'],r['source_rowid'],r['entry_name']) and first <= gid <= last, 'Target metadata mismatch')
                require(group in GROUP_COUNTS and status in EXPECTED, 'Unexpected group/status')
                require((int(r['alerts']) > 0) == (status in ('flagged','flagged_context_unresolved')), 'Alert/status mismatch')
                batch_counts[status] += 1
                if status in ('flagged','no_mapped_alert'):
                    require(size is not None and size >= 0 and repository, 'Missing size or repository')
                    records.append((h, group, int(size), gid, repository, int(status=='flagged')))
        require(batch_counts == Counter(s['target_status']) and sum(batch_counts.values()) == s['targets'], 'Batch count mismatch')
        totals.update(batch_counts)
        provenance.append({'start':first,'end':last,'target_csv_sha256':checksum})
    require(next_id == THROUGH+1 and seen == set(planned) and totals == EXPECTED, 'Coverage or outcomes mismatch')
    df = pd.DataFrame(records, columns=['entry_sha','reuse_group','size_bytes','context_id','repository','flagged'])
    for group,(n,k) in GROUP_COUNTS.items():
        d = df[df.reuse_group==group]
        require(len(d)==n and d.flagged.sum()==k, 'Reuse group counts mismatch')
    return df, {'plan_sha256':digest, 'batches':provenance, 'outcomes':dict(totals), 'configuration':config}


def fit_models(df):
    # The same analysis rows are used in each model. D has no positive outcomes.
    d = df[df.reuse_group.isin(['A','B','C'])].copy()
    d['log2_size'] = np.log2(d.size_bytes + 1.0)
    d['reuse_group'] = pd.Categorical(d.reuse_group, categories=['A','B','C'])
    groups = pd.factorize(d.repository)[0]
    term = 'C(reuse_group, Treatment(reference="A"))'
    formulas = {'M1_unadjusted':f'flagged ~ {term}',
                'M2_log_size':f'flagged ~ {term} + log2_size',
                'M3_spline_size':f'flagged ~ {term} + bs(log2_size, df=4, degree=3)'}
    results, diagnostics = [], []
    for label, formula in formulas.items():
        print('Fitting', label, flush=True)
        fit = smf.glm(formula, data=d, family=sm.families.Binomial()).fit(
            cov_type='cluster', cov_kwds={'groups':groups,'use_correction':True})
        require(fit.converged and int(fit.nobs)==len(d), 'Model failed convergence or changed sample')
        require(np.isfinite(fit.params).all() and np.isfinite(fit.bse).all(), 'Nonfinite model results')
        ci = fit.conf_int()
        for name in fit.params.index:
            if name.startswith(term) or name == 'log2_size':
                results.append({'model':label,'term':name,'odds_ratio':float(np.exp(fit.params[name])),
                                'ci_lower':float(np.exp(ci.loc[name,0])), 'ci_upper':float(np.exp(ci.loc[name,1])),
                                'p_value':float(fit.pvalues[name]), 'coefficient':float(fit.params[name]),
                                'cluster_se':float(fit.bse[name])})
        diagnostics.append({'model':label,'formula':formula,'n':int(fit.nobs),'positive':int(d.flagged.sum()),
                            'repository_clusters':int(d.repository.nunique()), 'context_clusters':int(d.context_id.nunique()),
                            'converged':bool(fit.converged),'aic':float(fit.aic),'log_likelihood':float(fit.llf)})
    return pd.DataFrame(results), diagnostics


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=Path('/mnt/scratch/users')/os.environ['USER']/'gitskills')
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    require(not args.output.exists(), 'Choose a new output directory')
    df, audit=load_snapshot(args.root)
    print('SNAPSHOT VALIDATED:',len(df),'resolved targets',flush=True)
    summary=df.groupby('reuse_group').agg(targets=('flagged','size'),flagged=('flagged','sum'),median_bytes=('size_bytes','median'),repositories=('repository','nunique'))
    summary['rate_percent']=100*summary.flagged/summary.targets
    print(summary.to_string(),flush=True)
    results, diagnostics=fit_models(df)
    args.output.mkdir(parents=True,exist_ok=False)
    df.to_csv(args.output/'resolved_targets.csv',index=False)
    summary.to_csv(args.output/'descriptive.csv')
    results.to_csv(args.output/'odds_ratios.csv',index=False)
    audit.update({'status':'passed','through':THROUGH,'script_sha256':sha(Path(__file__)),
                  'models':diagnostics,'versions':{'pandas':pd.__version__,'numpy':np.__version__,'scipy':scipy.__version__,'statsmodels':statsmodels.__version__},
                  'excluded_from_models':{'unresolved_context_targets':5710,'group_D_resolved_targets':67},
                  'note':'Exploratory conditional association in resolved A-C targets; repository-clustered covariance does not remove confounding or all cross-repository dependence. No vulnerability ground truth.'})
    audit['outputs_sha256']={f.name:sha(f) for f in args.output.glob('*.csv')}
    (args.output/'model_audit.json').write_text(json.dumps(audit,indent=2),encoding='utf-8')
    print('\nODDS RATIOS (repository-clustered 95% confidence intervals)')
    print(results.to_string(index=False,float_format=lambda x:f'{x:.6g}'))
    print('\nMODEL DIAGNOSTICS')
    print(pd.DataFrame(diagnostics).to_string(index=False))
    print('\nSaved:',args.output)

if __name__=='__main__':
    main()
