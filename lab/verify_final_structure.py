"""Recount the final artifacts without importing model fitting or its scorer."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import csv
import json

ROOT=Path(__file__).resolve().parent
OUT=ROOT/"results/final-structure-audit"


def read(p):
    return json.loads(p.read_bytes())


def verify():
    lock=read(OUT/"protocol-lock.json")
    for name,digest in lock["files"].items():
        assert sha256((ROOT/name).read_bytes()).hexdigest()==digest, name
    assert sha256((ROOT/"results/srbh-chronological-v1/rules.json").read_bytes()).hexdigest()==lock["baseline"]
    result=read(OUT/"summary.json")
    assert result["candidate_hash"]==read(OUT/"candidate-lock.json")["sha256"]==sha256((OUT/"candidate.json").read_bytes()).hexdigest()
    assert result["confirmed"]==len(read(OUT/"candidate.json"))
    seen_fresh=set()
    last=read(OUT/"candidate-lock.json")["cutoff"]
    receipt={}
    for pack in (1,3,4):
        name=f"pack-{pack}"
        scores=defaultdict(Counter)
        indices=set()
        by=defaultdict(Counter)
        n=changes=0
        cur=result["transfer"][name]
        assert last<cur["start"]
        pair_file=OUT/f"{name}-pairs.csv"
        with pair_file.open(encoding="utf8",newline="") as f:
            for row in csv.DictReader(f):
                i=int(row["source_index"])
                assert i not in indices and last<=row["utc"]
                indices.add(i)
                last=row["utc"]
                y,b,c,new=(int(row[key]) for key in ("label","B","C","first_unseen"))
                assert set((y,b,c,new))<={0,1} and c>=b
                m=Counter({"attack" if y else "normal":1})
                for k,p in (("B",b),("C",c)):
                    if y!=p:
                        m[k+("_FN" if y else "_FP")]+=1
                scores["all"].update(m)
                by[row["endpoint"]].update(m)
                if new:
                    h=row["identity_sha256"]
                    assert h not in seen_fresh
                    seen_fresh.add(h)
                    scores["first_unseen"].update(m)
                n+=1
                changes+=b!=c
        assert last==cur["end"] and n==lock["profiles"][str(pack)]["timestamped"]
        for group,m in cur["scores"].items():
            assert scores[group]==Counter(m)
        with (OUT/f"{name}-endpoints.csv").open(encoding="utf-8-sig",newline="") as f:
            for row in csv.DictReader(f):
                m=by.pop(row["endpoint"],Counter())
                for key in ("normal","attack","B_FP","C_FP","B_FN","C_FN"):
                    assert m[key]==int(row[key+"_rows" if key in ("normal","attack") else key])
        assert not by
        if not result["confirmed"]:
            assert changes==0 and not cur["passed"]
        receipt[name]=dict(paired=n,changed=changes,unique_source_indices=len(indices),
                           paired_csv_sha256=sha256(pair_file.read_bytes()).hexdigest())
    assert result["retrospective_transfer_passed"]==all(s["passed"] for s in result["transfer"].values())
    return receipt


if __name__=="__main__":
    result=verify()
    (OUT/"independent-recount.json").write_text(json.dumps(result,indent=2)+"\n",encoding="ascii")
    print(result)
