"""Reproduce the init_skill.py baseline and compare literal-normalised five-grams.
Read-only SQLite; never executes dataset source. Python 3.12.4 recommended
(the interpreter recorded in the validation pilot).
"""
import argparse
import csv
import hashlib
import io
import json
import sqlite3
import sys
import token
import tokenize
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

SKILL = 'skill-creator'
FILENAME = 'scripts/init_skill.py'
SQL = '''SELECT s.entry_sha, s.repo_full_name, s.entry_size, s.content
FROM artifact_siblings s JOIN artifacts a
 ON s.repo_full_name = a.repo_full_name AND s.artifact_path = a.path
WHERE a.name = ? AND s.entry_name = ? AND s.entry_type = 'file'
 AND s.content_fetched = 1 AND s.content IS NOT NULL AND LENGTH(s.content) > 0
 AND s.entry_sha IS NOT NULL AND TRIM(s.entry_sha) != '' AND s.entry_size > 0
 AND INSTR(s.content, CHAR(0)) = 0
ORDER BY s.entry_sha, s.repo_full_name'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git_sha(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def read_csv(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def write_csv(path, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def fingerprint(data):
    # The baseline reproduces the previous inline experiment exactly.
    ignored = {tokenize.ENCODING, tokenize.COMMENT, tokenize.NL, tokenize.ENDMARKER}
    structural_markers = {tokenize.INDENT, tokenize.DEDENT, tokenize.NEWLINE}
    literal_types = {tokenize.STRING}
    # Python 3.12 tokenises f-string text separately from embedded expressions.
    for name in ('FSTRING_MIDDLE',):
        if hasattr(token, name):
            literal_types.add(getattr(token, name))
    baseline = [(t.type, '' if t.type in structural_markers else t.string)
                for t in tokenize.tokenize(io.BytesIO(data).readline)
                if t.type not in ignored]
    require(len(baseline) >= 5, 'Insufficient tokens')
    structural = [(kind, '<LITERAL>' if kind in literal_types else value)
                  for kind, value in baseline]
    return baseline, structural


def grams(seq):
    return {tuple(seq[i:i+5]) for i in range(len(seq)-4)}


def compare(a, b):
    shared, union = len(a & b), len(a | b)
    return shared, union, shared / union


def band(score):
    if score == 1: return '1.00'
    if score >= .9: return '0.90-<1.00'
    if score >= .7: return '0.70-<0.90'
    if score >= .5: return '0.50-<0.70'
    return '<0.50'


def text(data):
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    return data.decode(encoding)


def diagnose(a, b, tokens_a, tokens_b):
    ta, tb = text(a), text(b)
    def lf(s): return s.replace('\r\n', '\n').replace('\r', '\n')
    def newline_counts(s):
        return (s.count('\r\n'), s.count('\n')-s.count('\r\n'), s.count('\r')-s.count('\r\n'))
    return dict(reference_bytes=len(a), candidate_bytes=len(b),
                reference_utf8_bom=a.startswith(b'\xef\xbb\xbf'), candidate_utf8_bom=b.startswith(b'\xef\xbb\xbf'),
                decoded_text_equal=ta == tb, splitlines_equal=ta.splitlines() == tb.splitlines(),
                equal_after_line_ending_normalisation=lf(ta) == lf(tb),
                equal_after_line_endings_and_final_newlines=lf(ta).rstrip('\n') == lf(tb).rstrip('\n'),
                reference_crlf_lf_cr='/'.join(map(str, newline_counts(ta))),
                candidate_crlf_lf_cr='/'.join(map(str, newline_counts(tb))),
                baseline_token_sequence_equal=tokens_a[0] == tokens_b[0],
                structural_token_sequence_equal=tokens_a[1] == tokens_b[1],
                reference_token_count=len(tokens_a[0]), candidate_token_count=len(tokens_b[0]))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--database', type=Path, required=True)
    p.add_argument('--similarity', type=Path, required=True)
    p.add_argument('--pilot', type=Path, required=True)
    args = p.parse_args()
    db, inp, pilot = (x.resolve(strict=True) for x in (args.database, args.similarity, args.pilot))
    meta = json.loads((pilot/'experiment.json').read_text(encoding='utf-8-sig'))
    require(meta['skill'] == SKILL and meta['filename'] == FILENAME, 'Unexpected pilot family')
    require(digest(inp.read_bytes()) == meta['input_sha256'], 'Original similarity CSV checksum mismatch')
    require(db.stat().st_size == meta['database_size'], 'Database byte size differs from pilot')
    if sys.version.split()[0] != meta['python'].split()[0]:
        print('WARNING: Python version differs from pilot; exact baseline reproduction is still required.', flush=True)
    rows = read_csv(inp)
    pairs = read_csv(pilot/'validation_pairs.csv')
    expected_n = sum(meta['band_population'].values())
    ref = meta['reference_sha']
    by_sha = {r['candidate_sha']: r for r in rows}
    require(len(rows) == len(by_sha) == expected_n and ref not in by_sha, 'Unexpected candidate membership')
    require(all(r['reference_sha'] == ref for r in rows), 'Reference mismatch')
    require(Counter(band(float(r['similarity'])) for r in rows) == Counter(meta['band_population']), 'Original similarity bands mismatch')
    require(len(pairs) == sum(meta['allocation'].values()) and len({r['candidate_sha'] for r in pairs}) == len(pairs), 'Pilot sample membership mismatch')
    require(Counter(r['similarity_band'] for r in pairs) == Counter(meta['allocation']), 'Pilot allocation mismatch')
    for r in pairs:
        require(r['reference_sha'] == ref and r['candidate_sha'] in by_sha and float(r['similarity']) == float(by_sha[r['candidate_sha']]['similarity']) and band(float(r['similarity'])) == r['similarity_band'], 'Pilot row mismatch')
    print('Reading verified source family...', flush=True)
    versions, repos = {}, defaultdict(set)
    rejected = 0
    with sqlite3.connect(db.as_uri()+'?mode=ro', uri=True) as con:
        con.execute('PRAGMA query_only=ON')
        for sha, repo, size, content in con.execute(SQL, (SKILL,FILENAME)):
            data = content.encode('utf-8') if isinstance(content,str) else content
            if not isinstance(data, bytes) or len(data) != size or git_sha(data) != sha:
                rejected += 1
                continue
            versions[sha] = data
            repos[sha].add(repo)
    require(set(versions) == set(by_sha) | {ref}, 'Verified source hash population changed')
    require(rejected == 0, 'Unexpected rejected source records; investigate before comparing')
    require(sorted(versions, key=lambda sha:(-len(repos[sha]),sha))[0] == ref, 'Reference selection differs')
    tokens = {sha:fingerprint(data) for sha,data in versions.items()}
    fingerprints = {sha:tuple(grams(seq) for seq in t) for sha,t in tokens.items()}
    out_rows = []
    for r in rows:
        sha = r['candidate_sha']
        require(len(repos[ref]) == int(r['reference_repositories']) and len(repos[sha]) == int(r['candidate_repositories']) and len(repos[ref]&repos[sha]) == int(r['shared_repositories']), 'Repository counts differ: '+sha)
        n,d,score = compare(fingerprints[ref][0],fingerprints[sha][0])
        require(n == int(r['shared_fivegrams']) and d == int(r['union_fivegrams']) and abs(score-float(r['similarity'])) < 1e-12, 'Baseline score mismatch: '+sha)
        sn,sd,ss = compare(fingerprints[ref][1],fingerprints[sha][1])
        out_rows.append(dict(**r, structural_shared_fivegrams=sn, structural_union_fivegrams=sd,
                             structural_similarity=ss, delta_percentage_points=100*(ss-score),
                             content_band=band(score), structural_band=band(ss),
                             baseline_token_sequence_equal=tokens[ref][0] == tokens[sha][0],
                             structural_token_sequence_equal=tokens[ref][1] == tokens[sha][1]))
    results = {r['candidate_sha']:r for r in out_rows}
    pilot_rows, diagnostics = [], []
    for r in pairs:
        sha = r['candidate_sha']; result = results[sha]
        pilot_rows.append(dict(**r, structural_similarity=result['structural_similarity'], delta_percentage_points=result['delta_percentage_points'], structural_band=result['structural_band'], structural_token_sequence_equal=result['structural_token_sequence_equal']))
        if r['textual_line_diff_present'].lower() == 'false':
            diagnostics.append(dict(case=r['case'], reference_sha=ref, candidate_sha=sha,
                                    **diagnose(versions[ref], versions[sha], tokens[ref],tokens[sha])))
    bands = ['1.00','0.90-<1.00','0.70-<0.90','0.50-<0.70','<0.50']
    baseline_counts = Counter(r['content_band'] for r in out_rows)
    structural_counts = Counter(r['structural_band'] for r in out_rows)
    out = inp.parent / ('structural_similarity_' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ'))
    out.mkdir()
    write_csv(out/'dual_similarity.csv',out_rows)
    write_csv(out/'pilot_dual_similarity.csv',pilot_rows)
    if diagnostics: write_csv(out/'empty_diff_diagnostics.csv',diagnostics)
    write_csv(out/'band_summary.csv',[dict(band=b, content_count=baseline_counts[b], structural_count=structural_counts[b]) for b in bands])
    audit = dict(skill=SKILL, filename=FILENAME, reference_sha=ref, comparisons=len(out_rows), rejected_source_records=rejected, baseline_reproduced=True, database=str(db), database_size=db.stat().st_size, database_mtime_ns=db.stat().st_mtime_ns, input_sha256=digest(inp.read_bytes()), pilot_metadata_sha256=digest((pilot/'experiment.json').read_bytes()), pilot_pairs_sha256=digest((pilot/'validation_pairs.csv').read_bytes()), script_sha256=digest(Path(__file__).read_bytes()), python=sys.version, metric='set Jaccard on consecutive five tokens; same baseline; secondary normalises STRING and, when supported, FSTRING_MIDDLE values; identifiers, numbers, operators, control structure, f-string embedded expressions retained', note='Not semantic equivalence or proof of copying; literal normalisation can hide security-relevant changes. No source executed.', outputs_sha256={f.name:digest(f.read_bytes()) for f in sorted(out.glob('*.csv'))})
    (out/'experiment.json').write_text(json.dumps(audit,indent=2),encoding='utf-8')
    print('Baseline reproduced:',len(out_rows),'/',len(rows))
    print('Band                 Content  Structural')
    for b in bands: print(f'{b:20} {baseline_counts[b]:7} {structural_counts[b]:11}')
    print('Selected pilot comparisons (content -> structural):')
    for r in pilot_rows:
        print(f"{r['case']} {float(r['similarity']):.4f} -> {r['structural_similarity']:.4f}")
    for r in diagnostics:
        print(f"{r['case']} empty diff: decoded_equal={r['decoded_text_equal']} newline_normalised_equal={r['equal_after_line_ending_normalisation']} final_newline_normalised_equal={r['equal_after_line_endings_and_final_newlines']} token_sequence_equal={r['baseline_token_sequence_equal']}")
    print('Output:',out)

if __name__ == '__main__':
    main()
