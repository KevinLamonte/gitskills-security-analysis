#!/usr/bin/env python3
"""Read-only audit of retained CodeQL SARIF, using the original context manifests.
No dataset code is imported, compiled or executed. Original outputs are untouched.
"""
import argparse
import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

EXTRACTED = 'py/diagnostics/successfully-extracted-files'
EXPECTED = 'py/baseline/expected-extracted-files'
SYNTAX = 'py/diagnostics/syntax-error'
WARN = 'py/diagnostics/extraction-warnings'

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def readcsv(p):
    with p.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))

def readjson(p):
    return json.loads(p.read_text(encoding='utf-8-sig'))

def writecsv(p, rows, fields):
    with p.open('w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)

def need(ok, message):
    if not ok: raise ValueError(message)

def location(loc, run, source):
    a = loc.get('physicalLocation', {}).get('artifactLocation', {})
    if 'index' in a:
        i = a['index']; arts = run.get('artifacts', [])
        if not isinstance(i,int) or not 0 <= i < len(arts): return None
        a = {**arts[i].get('location',{}), **a}
    uri = a.get('uri'); base = a.get('uriBaseId')
    if not isinstance(uri,str) or not uri or base not in (None,'%SRCROOT%'): return None
    parts = urlsplit(uri)
    if parts.query or parts.fragment or parts.scheme not in ('','file') or parts.netloc not in ('','localhost'): return None
    p = unquote(parts.path).replace('\\','/')
    if parts.scheme == 'file' and re.match(r'^/[A-Za-z]:/',p): p = p[1:]
    if p.startswith('/') or re.match(r'^[A-Za-z]:/',p):
        prefix = source.resolve().as_posix().rstrip('/') + '/'
        if not p.startswith(prefix):
            # Windows paths are case insensitive; Linux paths are not.
            if not re.match(r'^[A-Za-z]:/',prefix) or not p.casefold().startswith(prefix.casefold()): return None
        p = p[len(prefix):]
    if any(x in ('','..','.') for x in p.split('/')) or PurePosixPath(p).is_absolute(): return None
    return p

def inspect(report, source, names):
    # Match exact paths, never basenames. The original manifests disallow case collisions.
    lookup = {n.casefold():n for n in names}
    need(len(lookup)==len(names),'Ambiguous manifest path')
    counters = Counter(); seen = defaultdict(set); issues = defaultdict(set); unmapped = []
    runs = report.get('runs',[]); inv_count = 0; execution_ok = True
    for run in runs:
        for inv in run.get('invocations',[]):
            inv_count += 1; execution_ok &= inv.get('executionSuccessful') is True
            for n in inv.get('toolExecutionNotifications',[]):
                rid = n.get('descriptor',{}).get('id',''); counters[rid] += 1
                if rid not in (EXTRACTED,EXPECTED,SYNTAX,WARN) and n.get('level') not in ('error','warning'): continue
                locations = n.get('locations',[])
                if not locations: unmapped.append((rid,'<no location>')); continue
                for loc in locations:
                    path = location(loc,run,source)
                    name = lookup.get(path.casefold()) if path else None
                    if name is None: unmapped.append((rid,path or '<unresolved>')); continue
                    if rid in (EXTRACTED,EXPECTED): seen[rid].add(name)
                    else: issues[name].add(rid)
    complete = bool(runs and inv_count and execution_ok and seen[EXTRACTED]==names and seen[EXPECTED]==names and not unmapped)
    return dict(complete=complete, invocation_count=inv_count, execution_ok=execution_ok, extracted=seen[EXTRACTED], expected=seen[EXPECTED], issues=issues, unmapped=unmapped, counters=counters)

def audit(scan, context, output):
    meta=readjson(scan/'experiment.json')
    for n in ('context_file_manifest.csv','selected_file_mapping.csv'):
        need(sha(context/n)==meta['manifest_sha256'][n],f'Original manifest checksum mismatch: {n}')
    manifest=readcsv(context/'context_file_manifest.csv'); groups=readcsv(scan/'group_summary.csv'); targets=readcsv(scan/'target_summary.csv'); selected=readcsv(context/'selected_file_mapping.csv')
    need(len(groups)==meta['groups'] and len(targets)==meta['target_hashes']==len(selected),'Unexpected summary counts')
    need(len({r['entry_sha'] for r in targets})==len(targets),'Duplicate target hashes')
    key=lambda t:(t['entry_sha'],t['rank'],t['reuse_group'],t['group'],t['entry_name'])
    need({key(t) for t in selected}=={(t['entry_sha'],t['rank'],t['reuse_group'],t['source_group'],t['source_filename']) for t in targets},'Target summary differs from selected manifest')
    bygroup=defaultdict(dict)
    for f in manifest:
        if f['status']!='verified_written': continue
        need(f['entry_name'] not in bygroup[f['group']], 'Duplicate manifest path')
        bygroup[f['group']][f['entry_name']]=f['entry_sha']
    groupout=[]; fileout=[]; states={}; diagnostic_counts=Counter()
    for g in groups:
        gid=g['group']; attempt=g['attempt']; names=set(bygroup[gid]); status=g['status']; p=None; data=None; error=''; reporthash=''
        need(re.fullmatch(r'group_\d+',gid),'Invalid group identifier')
        if status.startswith('completed'):
            need(re.fullmatch(r'attempt_\d+',attempt),'Invalid attempt identifier')
            p=scan/gid/attempt/'results.sarif'
            try:
                reporthash=sha(p); data=inspect(readjson(p),p.parent/'source',names)
            except (OSError,ValueError,KeyError,TypeError) as e: error=str(e)
        if data:
            diagnostic_counts.update(data['counters']); issues=data['issues']; syntax={n for n,r in issues.items() if SYNTAX in r}; warnings={n for n,r in issues.items() if WARN in r}
            coverage_ok=data['complete'] and len(names)==int(g['file_records']) and status=='completed'
            # Strict context policy: even a supporting-file failure can affect data flow.
            state='no_recorded_extraction_issue' if coverage_ok and not issues else 'context_diagnostic_issue' if coverage_ok else 'coverage_or_mapping_unresolved'
            for name in sorted(names):
                codes=issues.get(name,set())
                if codes or name not in data['extracted'] or name not in data['expected']:
                    fileout.append(dict(group=gid,entry_name=name,entry_sha=bygroup[gid][name],syntax_error=SYNTAX in codes,diagnostics=';'.join(sorted(codes)),extracted_notification=name in data['extracted'],expected_notification=name in data['expected']))
            if data['unmapped']: error='; '.join(f'{a}: {b}' for a,b in sorted(set(data['unmapped'])))
            row=dict(extracted=len(data['extracted']),expected_notifications=len(data['expected']),syntax_files=len(syntax),warning_files=len(warnings),diagnostic_files=len(issues),unmapped_notifications=len(data['unmapped']))
        else:
            state='report_unavailable_or_invalid' if status.startswith('completed') else 'not_completed'; issues={}; row=dict(extracted='',expected_notifications='',syntax_files='',warning_files='',diagnostic_files='',unmapped_notifications='')
        states[gid]=(state,issues)
        groupout.append(dict(group=gid,attempt=attempt,original_status=status,manifest_files=len(names),audit_status=state,sarif_sha256=reporthash,error=error,**row))
    targetout=[]
    for t in targets:
        gid=t['source_group']; name=t['source_filename']; state,issues=states.get(gid,('no_verified_representative',{})); codes=issues.get(name,set())
        old=t['status']; n=int(t['representative_alerts'] or 0)
        if old=='incomplete_or_unmapped': new='previously_unresolved'
        elif state=='no_recorded_extraction_issue': new='flagged' if n else 'no_mapped_alert'
        else: new='flagged_context_unresolved' if n else 'unresolved'
        targetout.append({**t,'audit_status':state,'representative_diagnostics':';'.join(sorted(codes)),'representative_syntax_error':SYNTAX in codes,'strict_outcome':new})
    output.mkdir(parents=True,exist_ok=False)
    writecsv(output/'group_audit.csv',groupout,list(groupout[0])); writecsv(output/'file_diagnostics.csv',fileout,['group','entry_name','entry_sha','syntax_error','diagnostics','extracted_notification','expected_notification']); writecsv(output/'target_audit.csv',targetout,list(targetout[0]))
    strata=[]
    for s in sorted({t['reuse_group'] for t in targetout}):
        subset=[t for t in targetout if t['reuse_group']==s]; c=Counter(t['strict_outcome'] for t in subset); strata.append(dict(stratum=s,selected=len(subset),flagged=c['flagged'],no_mapped_alert=c['no_mapped_alert'],flagged_context_unresolved=c['flagged_context_unresolved'],unresolved=c['unresolved'],previously_unresolved=c['previously_unresolved']))
    writecsv(output/'stratum_audit.csv',strata,list(strata[0]))
    result=dict(scan=str(scan),context=str(context),group_status=dict(Counter(g['audit_status'] for g in groupout)),syntax_error_file_occurrences=sum(f['syntax_error'] for f in fileout),diagnostic_file_occurrences=sum(bool(f['diagnostics']) for f in fileout),representatives_with_syntax_errors=sum(t['representative_syntax_error'] for t in targetout),target_status=dict(Counter(t['strict_outcome'] for t in targetout)),notification_counts=dict(diagnostic_counts),strata=strata,input_sha256={n:sha(scan/n) for n in ('experiment.json','group_summary.csv','target_summary.csv')},script_sha256=sha(Path(__file__)),output_sha256={p.name:sha(p) for p in output.glob('*.csv')},note='Conservative context policy: any mapped extraction warning, syntax error or incomplete per-file coverage makes the context unresolved; existing positive alerts are retained separately. No recorded issue is not proof of complete semantic analysis or absence of vulnerabilities.')
    (output/'audit_summary.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8'); print(json.dumps(result,indent=2))

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--scan',type=Path,required=True); p.add_argument('--context',type=Path,required=True); p.add_argument('--output',type=Path,required=True); a=p.parse_args(); audit(a.scan.resolve(),a.context.resolve(),a.output.resolve())

if __name__=='__main__': main()
