#!/usr/bin/env python3
"""Deterministic source-evidence triage, NOT vulnerability ground truth.
Uses existing verified evidence packs; never imports or executes dataset source.
Requires the existing unattended_flagged_review.py parser beside this script.
"""
import argparse, ast, csv, hashlib, io, json, sys, warnings, zipfile
from collections import Counter, defaultdict
from pathlib import Path
import unattended_flagged_review as p

QUESTIONS = {
 'clear-text-logging-sensitive-data':'Is the actual logged value private, and who can read the output?',
 'clear-text-storage-sensitive-data':'Is the persisted value private, and what protects its destination?',
 'incomplete-url-substring-sanitization':'Does the substring check enforce a security boundary or only classify/assert data?',
 'path-injection':'Is the path attacker-controlled, and is access restricted to the intended location?',
 'stack-trace-exposure':'Can an untrusted recipient receive sensitive exception details?',
 'bad-tag-filter':'Is the result used as trusted HTML or only processed as text?',
 'overly-large-range':'Does the regular expression range unintentionally match extra characters, and does it matter?',
 'weak-sensitive-data-hashing':'Is sensitive data hashed for a security purpose using inadequate protection?',
 'redos':'Is there expensive regex matching on attacker-controlled input without effective bounds?',
 'polynomial-redos':'Is there expensive regex matching on attacker-controlled input without effective bounds?',
 'insecure-temporary-file':'Can non-atomic temporary naming cause a race in the actual environment?',
 'insecure-protocol':'Is weak protocol selection operational rather than an intentional test?',
 'insecure-default-protocol':'Can the default protocol negotiate an insecure version?',
 'paramiko-missing-host-key-validation':'Does a real connection trust unknown host keys without independent verification?',
 'bind-socket-all-network-interfaces':'Is binding broadly unintended or insufficiently protected?',
 'command-line-injection':'Can untrusted input alter command interpretation?',
 'flask-debug':'Can a debugger be enabled in an exposed deployment?',
 'http-response-splitting':'Can untrusted input inject response delimiters despite framework protections?',
 'weak-cryptographic-algorithm':'Is the weak algorithm used for a security-sensitive purpose?',
 'full-ssrf':'Can an untrusted caller influence a privileged server-side request destination?',
 'reflective-xss':'Can untrusted content reach HTML rendering without effective escaping?',
 'url-redirection':'Can untrusted input control a security-relevant redirect?',
 'sql-injection':'Can untrusted values alter SQL syntax rather than being bound parameters?',
 'regex-injection':'Can untrusted input control regex syntax without escaping?',
 'cookie-injection':'Can untrusted input alter a security-sensitive cookie?',
 'code-injection':'Can untrusted data become executable code?',
 'xml-bomb':'Can untrusted XML trigger unsafe entity expansion?',
 'template-injection':'Can untrusted data become executable template syntax?',
 'unsafe-deserialization':'Can untrusted serialized data reach unsafe deserialization?',
 'incomplete-hostname-regexp':'Does the regex enforce a hostname trust boundary and permit unintended hosts?',
 'csrf-protection-disabled':'Are state-changing routes exposed without effective CSRF protection?',
}

def require(ok,msg):
    if not ok: raise ValueError(msg)

def qname(n):
    if isinstance(n,ast.Name): return n.id
    if isinstance(n,ast.Attribute):
        base=qname(n.value)
        return base+'.'+n.attr if base else ''
    return ''

def tail(n): return qname(n).rsplit('.',1)[-1]

def span(n,lines):
    if not hasattr(n,'lineno') or not hasattr(n,'end_lineno'): return None
    # AST offsets are UTF-8 bytes; only compare SARIF columns on ASCII prefixes
    # to avoid ambiguity between Unicode codepoint and UTF-16 column conventions.
    l,e=n.lineno,n.end_lineno
    try:
        a=lines[l].encode()[:n.col_offset].decode(); b=lines[e].encode()[:n.end_col_offset].decode()
    except (KeyError,UnicodeError): return None
    if not a.isascii() or not b.isascii(): return None
    return (l,len(a)+1,e,len(b)+1)

def exact_region(s):
    r=s['locations'][0]['physicalLocation']['region']
    if not all(isinstance(r.get(k),int) for k in ('startLine','startColumn','endColumn')): return None
    return (r['startLine'],r['startColumn'],r.get('endLine',r['startLine']),r['endColumn'])

def within(outer,inner):
    return outer and inner and outer[:2]<=inner[:2] and inner[2:]<=outer[2:]

def import_aliases(tree):
    # Recognize module imports only when the name has exactly one binding in
    # this file. Conservative: unrelated scope rebinding also disqualifies it.
    aliases=defaultdict(list); bindings=Counter()
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):
            for x in n.names:
                a=x.asname or x.name.split('.')[0]; bindings[a]+=1; aliases[a].append((x.name if x.asname else x.name.split('.')[0],n.lineno))
        elif isinstance(n,ast.ImportFrom):
            for x in n.names:
                a=x.asname or x.name; bindings[a]+=1
                if n.level==0 and n.module: aliases[a].append((n.module+'.'+x.name,n.lineno))
        elif isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)): bindings[n.id]+=1
        elif isinstance(n,ast.arg): bindings[n.arg]+=1
        elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)): bindings[n.name]+=1
        elif isinstance(n,ast.ExceptHandler) and n.name: bindings[n.name]+=1
        elif isinstance(n,(ast.MatchAs,ast.MatchStar)) and n.name: bindings[n.name]+=1
        elif isinstance(n,ast.MatchMapping) and n.rest: bindings[n.rest]+=1
    return {a:v[0] for a,v in aliases.items() if len(v)==1 and bindings[a]==1}

def imported_name(node,aliases):
    n=qname(node); first,sep,rest=n.partition('.')
    if first not in aliases: return '',None
    name,line=aliases[first]
    if line>node.lineno: return '',None
    return name+(sep+rest if sep else ''),line

def parse(lines):
    if sum(len(v) for v in lines.values())>1_000_000: return None,'source_size_limit'
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',SyntaxWarning)
            tree=ast.parse('\n'.join(lines.values()))
        nodes=list(ast.walk(tree)); parents={child:parent for parent in nodes for child in ast.iter_child_nodes(parent)}
        return (nodes,parents,import_aliases(tree)),''
    except (SyntaxError,ValueError,RecursionError,MemoryError) as e: return None,type(e).__name__

def ancestors(n,parents):
    while n in parents:
        n=parents[n]; yield n

def classify(a,case,lines,parsed,s,missing,other):
    rule=a['rule_id'].removeprefix('py/'); line=int(a['line']); region=exact_region(s)
    facts=[]; risk=[]; counter=[]; notes=[]
    def add(bucket,kind,n,extra=()):
        item={'fact':kind,'line':n.lineno,'end_line':n.end_lineno,'additional_lines':list(extra)}
        if item not in facts: facts.append(item); bucket.append(kind)
    if parsed is None: return 'unresolved',facts,'AST unavailable; source context still requires review'
    nodes,parents,aliases=parsed
    if region is None or not (line in lines): return 'unresolved',facts,'Primary span unavailable'
    expressions=[n for n in nodes if isinstance(n,ast.expr) and span(n,lines)==region]
    # Exact span anchors; enclosing calls/compare nodes are used only when the
    # SARIF region lies within that expression. Never choose by basename.
    calls=[n for n in nodes if isinstance(n,ast.Call) and within(span(n,lines),region)]
    compares=[n for n in nodes if isinstance(n,ast.Compare) and within(span(n,lines),region)]
    for n in expressions:
        if rule in ('clear-text-logging-sensitive-data','clear-text-storage-sensitive-data'):
            if isinstance(n,ast.Constant): add(counter,'flagged_expression_literal_no_runtime_input',n)
            if isinstance(n,ast.JoinedStr) and all(isinstance(v,ast.Constant) for v in n.values): add(counter,'flagged_fstring_no_interpolation',n)
            if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in ('len','bool'):
                add(counter,'flagged_expression_len_or_bool_syntax',n)
        if rule in ('incomplete-url-substring-sanitization','incomplete-hostname-regexp','bad-tag-filter'):
            if any(isinstance(x,ast.Assert) for x in ancestors(n,parents)): add(counter,'flagged_expression_inside_assert',n)
    if rule in ('clear-text-logging-sensitive-data','clear-text-storage-sensitive-data'):
        # The SARIF source location can itself be a literal collection or a
        # metadata computation. This is a review lead, not proof of non-sensitivity.
        def static_literal(n):
            if isinstance(n,ast.Constant): return True
            if isinstance(n,(ast.List,ast.Tuple,ast.Set)): return all(static_literal(x) for x in n.elts)
            if isinstance(n,ast.Dict): return all(k is not None and static_literal(k) and static_literal(v) for k,v in zip(n.keys,n.values))
            return False
        for loc in s.get('relatedLocations',[]):
            if not loc.get('message',{}).get('text','').startswith('sensitive data'): continue
            phys=loc.get('physicalLocation',{}); art=phys.get('artifactLocation',{}); reg=phys.get('region',{})
            if art.get('uri')!=a['raw_uri'] or art.get('uriBaseId') not in (None,'%SRCROOT%'): continue
            if not all(isinstance(reg.get(k),int) for k in ('startLine','startColumn','endColumn')): continue
            target=(reg['startLine'],reg['startColumn'],reg.get('endLine',reg['startLine']),reg['endColumn'])
            for n in nodes:
                if not isinstance(n,ast.expr) or span(n,lines)!=target: continue
                if static_literal(n): add(counter,'sarif_sensitive_source_is_literal_expression',n)
                if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in ('len','bool'): add(counter,'sarif_sensitive_source_len_or_bool_syntax',n)
                if isinstance(n,ast.Compare): add(counter,'sarif_sensitive_source_comparison_expression',n)
    if rule=='incomplete-url-substring-sanitization':
        for n in compares:
            if any(isinstance(op,(ast.In,ast.NotIn)) for op in n.ops):
                add(notes,'membership_comparison_at_alert',n)
                if any(isinstance(x,ast.Assert) for x in ancestors(n,parents)): add(counter,'membership_comparison_inside_assert',n)
    for n in calls:
        name,il=imported_name(n.func,aliases); end=tail(n.func)
        if rule=='insecure-temporary-file' and name=='tempfile.mktemp':
            add(risk,'import_linked_tempfile_mktemp_call',n,[il])
        if rule=='paramiko-missing-host-key-validation' and end=='set_missing_host_key_policy':
            for x in n.args+[k.value for k in n.keywords]:
                if isinstance(x,ast.Call):
                    policy,pl=imported_name(x.func,aliases)
                    if policy in ('paramiko.AutoAddPolicy','paramiko.WarningPolicy','paramiko.client.AutoAddPolicy','paramiko.client.WarningPolicy'):
                        add(risk,'import_linked_permissive_policy_argument',n,[pl,x.lineno])
        if rule=='flask-debug' and end=='run' and any(k.arg=='debug' and isinstance(k.value,ast.Constant) and k.value.value is True for k in n.keywords):
            # Receiver identity and reachability are not proven by this syntax.
            add(risk,'run_call_debug_true_keyword',n)
        if rule in ('weak-sensitive-data-hashing','weak-cryptographic-algorithm') and name in ('hashlib.md5','hashlib.sha1','hashlib.sha256','hashlib.sha512','hashlib.new'):
            add(notes,'import_linked_hash_call_'+name.split('.')[-1],n,[il])
        if rule in ('clear-text-logging-sensitive-data','clear-text-storage-sensitive-data') and end in ('print','log','debug','info','warning','warn','error','exception','critical','write','write_text','write_bytes'):
            if n.args and all(isinstance(v,ast.Constant) for v in n.args) and all(k.arg is not None and isinstance(k.value,ast.Constant) for k in n.keywords):
                add(counter,'enclosing_output_call_literal_arguments_only',n)
            if any(isinstance(v,ast.JoinedStr) for v in n.args): add(notes,'output_call_interpolated_string_argument',n)
        if rule=='sql-injection' and end in ('execute','executemany') and len(n.args)>=2 and isinstance(n.args[0],ast.Constant) and isinstance(n.args[0].value,str):
            add(counter,'execute_literal_query_with_second_argument',n)
        if rule=='command-line-injection' and name in ('subprocess.run','subprocess.Popen','subprocess.call','subprocess.check_call','subprocess.check_output'):
            if any(k.arg=='shell' and isinstance(k.value,ast.Constant) and k.value.value is True for k in n.keywords): add(risk,'subprocess_shell_true',n,[il])
            if n.args and isinstance(n.args[0],(ast.List,ast.Tuple)): add(notes,'subprocess_sequence_argument',n,[il])
        if rule=='code-injection' and isinstance(n.func,ast.Name) and end in ('eval','exec'): add(risk,'eval_or_exec_call_syntax',n)
        if rule=='unsafe-deserialization' and name in ('pickle.load','pickle.loads','dill.load','dill.loads'): add(risk,'import_linked_deserialization_call',n,[il])
        if rule=='bind-socket-all-network-interfaces' and end=='bind' and n.args and isinstance(n.args[0],(ast.Tuple,ast.List)) and n.args[0].elts:
            x=n.args[0].elts[0]
            if isinstance(x,ast.Constant) and x.value in ('','0.0.0.0','::'): add(risk,'bind_all_interfaces_literal',n)
    # These are triage directions, not true/false-positive classifications.
    status='mixed_evidence' if risk and counter else 'risk_pattern_observed' if risk else 'counterevidence_candidate' if counter else 'unresolved'
    return status,facts,QUESTIONS.get(rule,'Review the security property, source, sink, safeguards and trust boundary')

FIELDS=['case_id','alert_id','entry_sha','reuse_group','context_state','rule_id','line','column','status','facts_json','review_question','sarif_flow_count','unmatched_locations','omitted_context_files','human_classification','human_reason']

def run(args):
    out=args.output; require(not out.exists(),'Output already exists; choose a new directory')
    out.mkdir(parents=True)
    if args.archive:
        z=zipfile.ZipFile(args.archive)
        meta=json.loads(z.read('sampling_metadata.json')); manifest=json.loads(z.read('evidence_manifest.json'))['cases']
        def read(name): return list(csv.DictReader(io.StringIO(z.read(name).decode('utf-8-sig'))))
        require(p.sha(z.read('sample_files.csv'))==meta['sample_sha256'] and p.sha(z.read('sample_alerts.csv'))==meta['alerts_sha256'],'Sample checksum mismatch')
        cases=read('sample_files.csv'); alerts=read('sample_alerts.csv'); failures=[]
        for c in cases: c['context_state']='resolved'
        shards=[(z,manifest)]; source_hash=p.fsha(args.archive); expected=(240,442)
    else:
        root=args.evidence; index=p.load(root/'index_audit.json'); audit=p.load(root/'evidence_audit.json')
        for name,h in index['index_sha256'].items(): require(p.fsha(root/name)==h,'Index hash mismatch '+name)
        cases=p.rows(root/'all_files.csv'); alerts=p.rows(root/'all_alerts.csv'); manifest=p.load(root/'evidence_manifest.json'); failures=p.load(root/'extraction_errors.json')
        source_hash=p.fsha(root/'evidence_manifest.json'); expected=(8818,17626)
        require(Counter(c['context_state'] for c in cases)==Counter(resolved=8742,diagnostic_unresolved=76),'Context file totals mismatch')
        require(Counter(a['context_state'] for a in alerts)==Counter(resolved=17482,diagnostic_unresolved=144),'Context alert totals mismatch')
        def iterate():
            for sh in audit['shards']:
                path=root/sh['file']; require(p.fsha(path)==sh['sha256'],'Shard hash mismatch '+sh['file'])
                ms=[m for m in manifest if m['archive']==sh['file']]; require(len(ms)==sh['files'],'Shard count mismatch')
                with zipfile.ZipFile(path) as f: yield f,ms
        shards=iterate()
    cm={c['case_id']:c for c in cases}; by=defaultdict(list)
    for a in alerts: by[a['case_id']].append(a)
    require((len(cases),len(alerts))==expected and len(cm)==len(cases) and len({a['alert_id'] for a in alerts})==len(alerts) and set(cm)==set(by),'Population mismatch')
    require(len({c['entry_sha'] for c in cases})==len(cases),'Duplicate files')
    require(len(manifest)+len(failures)==len(cases) and {m['case_id'] for m in manifest+failures}==set(cm),'Evidence coverage mismatch')
    for c in cases: require(len(by[c['case_id']])==int(c['alert_count']),'Case count mismatch')
    results={}; file_status=defaultdict(Counter); summary=Counter(); rules=defaultdict(Counter); contexts=defaultdict(Counter); error_counts=Counter()
    def record(c,a,status,facts,question,s=None,missing=None,other=None):
        aid=a['alert_id']; require(aid not in results,'Duplicate review '+aid)
        results[aid]=dict(case_id=c['case_id'],alert_id=aid,entry_sha=c['entry_sha'],reuse_group=c['reuse_group'],context_state=c['context_state'],rule_id=a['rule_id'],line=a['line'],column=a['column'],status=status,facts_json=json.dumps(facts,separators=(',',':')),review_question=question,sarif_flow_count=len(s.get('codeFlows',[])) if s is not None else '',unmatched_locations=missing if missing is not None else '',omitted_context_files=other if other is not None else '',human_classification='',human_reason='')
        summary[status]+=1; rules[a['rule_id']][status]+=1; contexts[c['context_state']][status]+=1; file_status[c['case_id']][status]+=1
    for m in failures:
        c=cm[m['case_id']]
        for a in by[c['case_id']]: record(c,a,'evidence_missing',[],'Evidence extraction failed; no decision')
    processed=0
    for z,ms in shards:
        for m in ms:
            cid=m['case_id']; c=cm[cid]; ar=by[cid]; data=z.read(m['file']); require(p.sha(data)==m['sha256'],'Pack checksum mismatch '+cid)
            try:
                files,rs,missing,other=p.parse_pack(data,c,ar); lines=files[c['file']]; parsed,err=parse(lines)
                if err: error_counts[err]+=1
            except (ValueError,KeyError,UnicodeError,RecursionError) as e:
                error_counts['pack_'+type(e).__name__]+=1
                for a in ar: record(c,a,'review_error',[],'Evidence parser failed; no decision')
                continue
            for a in ar:
                s,r=rs[a['alert_id']]; require(s['ruleId']==r['id']==a['rule_id'],'Rule mismatch')
                require(s['locations'][0]['physicalLocation']['region']['startLine']==int(a['line']),'Location mismatch')
                status,facts,question=classify(a,c,lines,parsed,s,missing,other)
                record(c,a,status,facts,question,s,sum(x.get('alert_id')==a['alert_id'] for x in missing),len(other))
            processed+=1
        print(f'Processed {len(results)}/{len(alerts)} alerts; {dict(summary)}',flush=True)
    require(set(results)=={a['alert_id'] for a in alerts},'Review coverage mismatch')
    p.csvout(out/'alert_evidence.csv',FIELDS,[results[a['alert_id']] for a in alerts])
    frows=[]
    for c in cases:
        counts=file_status[c['case_id']]; require(sum(counts.values())==int(c['alert_count']),'File summary mismatch')
        frows.append(dict(case_id=c['case_id'],entry_sha=c['entry_sha'],reuse_group=c['reuse_group'],context_state=c['context_state'],alert_count=c['alert_count'],**{k:counts[k] for k in ('risk_pattern_observed','counterevidence_candidate','mixed_evidence','unresolved','review_error','evidence_missing')},human_classification=''))
    p.csvout(out/'file_evidence.csv',list(frows[0]),frows)
    rrows=[dict(rule_id=k,**{s:v[s] for s in ('risk_pattern_observed','counterevidence_candidate','mixed_evidence','unresolved','review_error','evidence_missing')},total=sum(v.values())) for k,v in sorted(rules.items())]
    p.csvout(out/'rule_summary.csv',list(rrows[0]),rrows)
    report=dict(status='completed',files=len(cases),alerts=len(alerts),counts=dict(summary),by_context={k:dict(v) for k,v in contexts.items()},by_rule={k:dict(v) for k,v in rules.items()},source_parse_issues=dict(error_counts),source_sha256=source_hash,script_sha256=p.fsha(Path(__file__)),parser_sha256=p.fsha(Path(p.__file__)),python=sys.version,output_sha256={n:p.fsha(out/n) for n in ('alert_evidence.csv','file_evidence.csv','rule_summary.csv')},note='Syntax evidence triage only; no automatic TP/FP labels. Risk patterns do not establish exploitability; counterevidence candidates do not demonstrate non-applicability. Imported API links are syntactic, not runtime name resolution. Source packs were originally Git-blob verified; AST parses reconstructed numbered text. Unmatched and omitted context recorded. No source executed.')
    p.atomic(out/'verification_summary.json',report); print(json.dumps(report,indent=2),flush=True)
    if args.archive: z.close()

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__); g=ap.add_mutually_exclusive_group(required=True); g.add_argument('--evidence',type=Path); g.add_argument('--archive',type=Path); ap.add_argument('--output',type=Path,required=True); run(ap.parse_args())
