"""Compare recorded Python inventories of all 11 divergent exact-SKILL.md pairs.
Read-only SQLite. Never run or import dataset source. CodeQL Python build-mode none.
Requires the existing trusted gitskills_pair_security.py helper beside this script.
"""
import argparse, csv, io, json, hashlib, re, sqlite3, subprocess, sys, zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import gitskills_pair_security as h

ARCHIVE_SHA = "617f2b2bd35f69911e80cf16225148a6d51cded7f1d0613f4e710f342ec527ab"
PACK = "codeql/python-queries@1.9.2"
CF = ["context","pair","skill_sha","repository","artifact_path","recorded_python_files",
      "verified_python_files","coverage_scanned","coverage_total","status","alerts","unmapped_alerts","error"]
FF = ["context","pair","rule_id","entry_name","entry_sha","start_line","message","sarif_run_index","sarif_result_index"]
PF = ["pair","skill_sha","left_context","right_context","left_status","right_status",
      "left_python_files","right_python_files","left_alerts","right_alerts","left_rule_counts","right_rule_counts",
      "comparison_status"]
MF = ["entry_name","entry_sha","entry_size","computed_git_sha","exported_bytes","status","error"]

def read_zip(z, name):
    return list(csv.DictReader(io.StringIO(z.read(name).decode("utf-8-sig"))))

def load_pairs(path):
    h.require(h.digest(path)==ARCHIVE_SHA,"Unexpected composition archive checksum")
    with zipfile.ZipFile(path) as z:
        h.require(z.testzip() is None,"Corrupt ZIP")
        meta=json.loads(z.read("experiment.json"))
        for n, sha in meta["output_sha256"].items():
            h.require(hashlib.sha256(z.read(n)).hexdigest()==sha,"Checksum mismatch: "+n)
        groups=defaultdict(list); inventories=defaultdict(dict)
        for r in read_zip(z,"context_inventories.csv"):
            h.require(r["status"]=="comparable","Non-comparable inventory")
            groups[r["sha"]].append((r["repository"],r["path"]))
        for r in read_zip(z,"recorded_siblings.csv"):
            if r["entry_type"]=="file" and r["entry_name"].lower().endswith(".py"):
                key=(r["sha"],r["repository"],r["path"])
                h.require(r["entry_name"] not in inventories[key],"Duplicate Python path")
                inventories[key][r["entry_name"]]=(r["entry_sha"],int(r["entry_size"]))
        pairs=[]
        for sha, locs in sorted(groups.items()):
            h.require(len(locs)==2 and locs[0][0]!=locs[1][0],"Unexpected context structure")
            a,b=sorted(locs)
            ia,ib=(inventories[(sha,*x)] for x in (a,b))
            if {k:v[0] for k,v in ia.items()}!={k:v[0] for k,v in ib.items()}:
                pairs.append((sha,a,b,ia,ib))
        h.require(len(groups)==1008 and len(pairs)==11,"Unexpected composition counts")
        h.require(sum(bool(i) for p in pairs for i in p[3:])==15,"Unexpected Python contexts")
        return pairs,meta

def extract(con,folder,sha,loc,expected):
    repo,path=loc
    matched=con.execute("""SELECT COUNT(*) FROM artifacts WHERE repo_full_name=? AND path=?
       AND lower(file_sha)=? AND filename='SKILL.md' AND composition_fetched=1 AND composition_truncated=0""",
       (repo,path,sha)).fetchone()[0]
    h.require(matched==1,"Skill location identity or composition flags changed")
    records=list(con.execute("""SELECT entry_name,entry_sha,entry_size,content_fetched,content
        FROM artifact_siblings WHERE repo_full_name=? AND artifact_path=?
        AND entry_type='file' AND lower(entry_name) LIKE '%.py' ORDER BY entry_name,entry_sha""",loc))
    actual={n:(s,size) for n,s,size,_,_ in records}
    h.require(len(actual)==len(records) and actual==expected,"Recorded Python inventory changed")
    source=folder/"source"; source.mkdir()
    files={}; manifest=[]
    counts=Counter(r[0].casefold() for r in records)
    for name,recorded,size,fetched,content in records:
        row=dict(entry_name=name,entry_sha=recorded,entry_size=size,status="rejected",error="")
        try:
            h.require(counts[name.casefold()]==1,"Case-insensitive path collision")
            h.require(fetched==1 and content is not None,"Source not fetched")
            data=content.encode("utf-8") if isinstance(content,str) else content
            h.require(isinstance(data,bytes) and len(data)>0 and b"\0" not in data,"Empty or invalid Python source")
            h.require(not any(x.startswith("._") or x=="__MACOSX" for x in name.split("/")),"Excluded metadata path")
            row.update(computed_git_sha=h.blob_sha(data),exported_bytes=len(data))
            h.require(row["computed_git_sha"]==recorded and len(data)==size,"Git blob SHA-1 or byte-size mismatch")
            dest=h.safe_path(source,name); dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open("xb") as f: f.write(data)
            row["status"]="verified"; files[name.casefold()]=row
        except (ValueError,OSError,UnicodeError) as e:
            row["error"]=str(e)
        manifest.append(row)
    h.write_csv(folder/"source_manifest.csv",manifest,MF)
    return source,files

def scan(con,folder,cid,pid,sha,loc,expected,cli,threads):
    folder.mkdir()
    row=dict(context=cid,pair=pid,skill_sha=sha,repository=loc[0],artifact_path=loc[1],
             recorded_python_files=len(expected),status="failed",error="")
    findings=[]
    try:
        source,files=extract(con,folder,sha,loc,expected)
        row["verified_python_files"]=len(files)
        if not expected:
            row["status"]="no_recorded_python"
            return row,findings
        if len(files)!=len(expected):
            row.update(status="excluded_incomplete_source",error="One or more recorded Python files could not be verified")
            return row,findings
        db=folder/"db"; report=folder/"results.sarif"
        rc,_=h.run_command([cli,"database","create",str(db),"--language=python",f"--source-root={source}",
                            "--build-mode=none",f"--threads={threads}"],folder/"create.log",folder)
        h.require(rc==0,f"CodeQL create exit {rc}")
        rc,_=h.run_command([cli,"database","analyze",str(db),PACK,"--format=sarif-latest",
                            f"--output={report}",f"--threads={threads}"],folder/"analyze.log",folder)
        h.require(rc==0,f"CodeQL analyze exit {rc}")
        coverage=re.findall(r"CodeQL scanned (\d+) out of (\d+) Python files",
                            (folder/"analyze.log").read_text(encoding="utf-8",errors="replace"))
        full=False
        if len(coverage)==1:
            a,b=map(int,coverage[0]); row.update(coverage_scanned=a,coverage_total=b)
            full=a==b==len(expected)
        runs=json.loads(report.read_text(encoding="utf-8-sig"))["runs"]
        h.require(bool(runs) and not any(i.get("executionSuccessful") is False for r in runs for i in r.get("invocations",[])),"Unsuccessful SARIF")
        unmapped=0
        for ri,run in enumerate(runs):
            for ii,result in enumerate(run.get("results",[])):
                locn=(result.get("locations") or [{}])[0].get("physicalLocation",{})
                f=h.map_location(locn.get("artifactLocation",{}),run,source,files)
                rule=result.get("ruleId")
                if not f or not rule: unmapped+=1
                findings.append(dict(context=cid,pair=pid,rule_id=rule,entry_name=f["entry_name"] if f else "",
                    entry_sha=f["entry_sha"] if f else "",start_line=locn.get("region",{}).get("startLine"),
                    message=result.get("message",{}).get("text"),sarif_run_index=ri,sarif_result_index=ii))
        row.update(alerts=len(findings),unmapped_alerts=unmapped,
                   status="completed" if full and not unmapped else "incomplete_coverage_or_unmapped")
    except Exception as e:
        row["error"]=str(e)
        findings=[]
    return row,findings

def compare(pid,sha,a,b,findings):
    row=dict(pair=pid,skill_sha=sha,left_context=a["context"],right_context=b["context"],
             left_status=a["status"],right_status=b["status"],left_python_files=a["recorded_python_files"],
             right_python_files=b["recorded_python_files"],left_alerts=a.get("alerts",""),right_alerts=b.get("alerts",""),
             comparison_status="incomplete")
    counts=[]
    for side in (a,b):
        counts.append(Counter(f["rule_id"] for f in findings if f["context"]==side["context"]))
    if a["status"]==b["status"]=="completed":
        x,y=counts
        row.update(left_rule_counts=json.dumps(dict(x),sort_keys=True),right_rule_counts=json.dumps(dict(y),sort_keys=True),
                   comparison_status="different_rule_presence" if x.keys()!=y.keys() else "different_rule_counts" if x!=y else "same_rule_counts")
    elif {a["status"],b["status"]}=={"completed","no_recorded_python"}:
        row["comparison_status"]="one_sided_python_alerts_observed" if a.get("alerts",0) or b.get("alerts",0) else "one_sided_python_no_alerts_observed"
        for side,c,label in zip((a,b),counts,("left","right")):
            if side["status"]=="completed": row[label+"_rule_counts"]=json.dumps(dict(c),sort_keys=True)
    return row

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--database",type=Path,required=True)
    p.add_argument("--composition",type=Path,required=True)
    p.add_argument("--codeql",type=Path,required=True)
    p.add_argument("--threads",type=int,default=2)
    a=p.parse_args(); h.require(a.threads>0,"Threads must be positive")
    db=a.database.resolve(strict=True); archive=a.composition.resolve(strict=True); cli=str(a.codeql.resolve(strict=True))
    pairs,meta=load_pairs(archive)
    h.require(db.stat().st_size==meta["database_size"] and db.stat().st_mtime_ns==meta["database_mtime_ns"],"Database size or modification time changed")
    version=subprocess.check_output([cli,"version"],text=True)
    h.require(re.search(r"(?<![\d.])2\.27\.6(?!\d|\.\d)",version) is not None,"Expected CodeQL 2.27.6")
    out=archive.parent/"skill_reuse_analysis"/("composition_security_"+datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ"))
    out.mkdir(parents=True)
    h.save_json(out/"experiment.json",dict(database=str(db),database_size=db.stat().st_size,database_mtime_ns=db.stat().st_mtime_ns,
        composition_sha256=h.digest(archive),script_sha256=h.digest(Path(__file__)),helper_sha256=h.digest(Path(h.__file__)),
        python=sys.version,codeql_version=version,query_pack=PACK,threads=a.threads,build_mode="none",pairs=11,contexts=22,
        selection="All 11 differing recorded Python inventories from the composition census; require every recorded Python file to be verified",
        note="No recorded Python is not zero vulnerabilities. Context differences are not causal; no direction or whole-skill security claim."))
    print("Output:",out,flush=True)
    summaries=[]; findings=[]; comparisons=[]
    with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as con:
        con.execute("PRAGMA query_only=ON"); con.execute("BEGIN")
        for i,(sha,left,right,il,ir) in enumerate(pairs,1):
            pid=f"pair_{i:03d}"; rows=[]
            for label,loc,expected in (("left",left,il),("right",right,ir)):
                cid=f"{pid}_{label}"
                row,fs=scan(con,out/cid,cid,pid,sha,loc,expected,cli,a.threads)
                summaries.append(row); findings.extend(fs); rows.append(row)
                h.save_json(out/cid/"checkpoint.json",dict(summary=row,findings=fs))
                h.write_csv(out/"context_summary.csv",summaries,CF); h.write_csv(out/"findings.csv",findings,FF)
                print(cid,row["status"],"alerts:",row.get("alerts","not measured"),row["error"],flush=True)
            comparisons.append(compare(pid,sha,*rows,findings))
            h.write_csv(out/"pair_comparison.csv",comparisons,PF)
    print("Context statuses:",dict(Counter(r["status"] for r in summaries)))
    print("Pair statuses:",dict(Counter(r["comparison_status"] for r in comparisons)))
    print("Output:",out)
if __name__=="__main__": main()
