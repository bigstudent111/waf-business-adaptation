"""Final one-shot offline ablation; writes paired results, never sends requests."""
from bisect import bisect_left
from collections import defaultdict
from hashlib import file_digest, sha256
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit

import atrdf_endpoint as ep
import atrdf_field_v2 as field

ROOT = ep.ROOT
OUT = ROOT/"results/final-structure-audit"
PROTOCOL = ROOT/"policy/final-structure-audit.json"
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
PARENT = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")


def mask(values):
    flags=0
    for v in values:
        if CONTROL.search(v): flags |= 1
        if PARENT.search(v): flags |= 2
        if "<" in v and ">" in v: flags |= 4
        if ("'" in v or '"' in v) and any(c in v for c in "()[]{}"): flags |= 8
    return flags


def signature(uri, media, body):
    if uri.lower().startswith(("http://","https://")):
        u=urlsplit(uri)
        path,q=u.path,u.query
    else:
        path,_,q=uri.partition("?")
    def form(text):
        return (s for pair in parse_qsl(text,keep_blank_values=True) for s in pair)
    values=form(body) if media.partition(";")[0].strip().lower()=="application/x-www-form-urlencoded" else [body]
    return mask([unquote(path)]),mask(form(q)),mask(values)


def collision(rows,base):
    normal={(r[3],r[4]) for r in rows if not r[5]}
    misses=[r for r in rows if r[5] and not base.get(r[4],0)]
    shared=[r for r in misses if (r[3],r[4]) in normal]
    return dict(baseline_misses=len(misses),unrecoverable_at_zero_extra_fp=len(shared),
                distinct_shared_missed_inputs=len({r[2] for r in shared}))


def main():
    OUT.mkdir(exist_ok=True)
    save=ep.prior.save
    raw=(ROOT/"results/srbh-chronological-v1/rules.json").read_bytes()
    assert sha256(raw).hexdigest()==ep.prior.FROZEN
    base=field.Base({tuple(r["feature"]):r["block"] for r in json.loads(raw)["baseline"]})
    profiles=json.loads((ROOT/"results/atrdf-endpoint-v1/time-lock.json").read_bytes())["profile"]
    def load(pack):
        profile=profiles[str(pack)]
        with (ROOT/f"datasets/atrdf/dataset_{pack}_train.json").open("rb") as f:
            assert file_digest(f,"sha256").hexdigest()==profile["sha256"]
        rows=ep.records(pack,dated_subset=pack in (3,4),field_features=signature)
        assert len(rows)==profile["timestamped"]
        return rows
    lock={str(p.relative_to(ROOT)):sha256(p.read_bytes()).hexdigest() for p in
          [PROTOCOL,ep.POLICY,field.P,ROOT/"atrdf_endpoint.py",ROOT/"atrdf_field_v2.py",
           ROOT/"srbh_chronological.py",ROOT/"atrdf_transfer.py",ROOT/"final_structure_audit.py"]}
    save(OUT/"protocol-lock.json",dict(files=lock,baseline=ep.prior.FROZEN,profiles=profiles))
    train=load(2)
    cut=bisect_left(train,(field.CFG["discovery_end_exclusive_utc"],))
    dev,conf=train[:cut],train[cut:]
    assert dev[-1][0]<conf[0][0]
    proposals,details=ep.fit(dev,base)
    rules,audit=field.confirm(dev,conf,proposals)
    split=defaultdict(set)
    for _,_,_,route,feat,_ in dev:
        split[route,feat[:4]].add(feat[4:])
    save(OUT/"development.json",dict(discovery=len(dev),confirmation=len(conf),old_cells=len(split),
        refined_cells=sum(len(v)>1 for v in split.values()),proposals=len(proposals),confirmed=len(rules),
        confirmation_support=audit,discovery_support=details))
    save(OUT/"candidate.json",sorted(rules))
    candidate_hash=sha256((OUT/"candidate.json").read_bytes()).hexdigest()
    save(OUT/"candidate-lock.json",dict(sha256=candidate_hash,cutoff=train[-1][0],baseline=ep.prior.FROZEN))
    seen={r[2] for r in train}
    end=train[-1][0]
    transfer={}
    for pack in (1,3,4):
        rows=load(pack)
        assert rows[0][0]>end
        name=f"pack-{pack}"
        score=ep.evaluate(name,rows,seen,base,rules,OUT)
        transfer[name]=dict(start=rows[0][0],end=rows[-1][0],excluded_undated=profiles[str(pack)]["invalid_dates"],
                            **score,collision=collision(rows,base))
        seen.update(r[2] for r in rows)
        end=rows[-1][0]
    save(OUT/"summary.json",dict(proposed=len(proposals),confirmed=len(rules),candidate_hash=candidate_hash,
         transfer=transfer,retrospective_transfer_passed=all(s["passed"] for s in transfer.values()),
         prospective_verified=False,deployed=False))
    print(json.dumps({k:{"scores":s["scores"],"collision":s["collision"],"passed":s["passed"]} for k,s in transfer.items()}))


if __name__=="__main__":
    main()
