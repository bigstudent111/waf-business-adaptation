"""Offline only. Writes de-identified paired decisions; never sends HTTP."""
from collections import Counter, defaultdict
import csv
from datetime import datetime, timedelta
from functools import lru_cache
import gzip
from hashlib import sha1, sha256
import json
from pathlib import Path
import string
from urllib.parse import parse_qsl, unquote, urlsplit

ROOT = Path(__file__).resolve().parent
DATA = ROOT/"datasets/srbh2020/data_capec_multilabel.csv.gz"
PROTOCOL = ROOT/"policy/srbh-chronological-v1.json"
OUT = ROOT/"results/srbh-chronological-v1"
NORMAL = "000 - Normal"
MONTHS = dict(zip("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(),range(1,13)))


def packed(obj):
    return json.dumps(obj,ensure_ascii=True,separators=(",",":")).encode()


def save(name,obj):
    (OUT/name).write_text(json.dumps(obj,sort_keys=True,indent=2)+"\n",encoding="utf-8")


@lru_cache(maxsize=20000)
def utc_day(stamp):
    day,month,rest=stamp.split("/")
    year,hour,minute,end=rest.split(":")
    sec,offset=end.split()
    local=datetime(int(year),MONTHS[month],int(day),int(hour),int(minute),int(sec))
    shift=int(offset[1:3])*60+int(offset[3:])
    return (local-timedelta(minutes=shift if offset[0]=="+" else -shift)).date().isoformat()


def records():
    with gzip.open(DATA,"rt",encoding="utf-8-sig",newline="") as stream:
        yield from csv.DictReader(stream)


def describe(r):
    target=r["request_http_request"]
    # Parse origin-form as a path, including leading double slashes.
    if target.lower().startswith(("https://","http://")):
        try:
            u=urlsplit(target)
            target=u.path+("?"+u.query if u.query else "")
        except ValueError:
            pass
    path,_,query=target.partition("?")
    path=unquote(path)
    qp=sorted(parse_qsl(query,keep_blank_values=True))
    method=r["request_http_method"].upper()
    media=r["request_content_type"].lower().split(";")[0].strip()
    body=r["request_body"]
    is_form=media=="application/x-www-form-urlencoded"
    bp=sorted(parse_qsl(body,keep_blank_values=True)) if is_form else []
    vals=[path]+[v for _,v in qp+bp]
    if not is_form and body: vals.append(body)
    n=len(qp)+len(bp)
    length=max(map(len,vals))
    punctuation=max(sum(c in string.punctuation for c in v) for v in vals)
    features=(method,sum(n>t for t in (0,1,4,16)),sum(length>t for t in (16,64,256,1024)),
              sum(punctuation>t for t in (1,4,12,32)))
    key=sha256(packed([method,path,qp,media,bp if is_form else body])).hexdigest()
    return key,sha256(path.encode()).digest()[:16],features


def fit(parent,rows,cfg):
    bins=defaultdict(lambda:[Counter(),set(),set()])
    for _,(label,day,path,feat) in rows:
        counts,days,paths=bins[feat]
        counts[label]+=1; days.add(day); paths.add(path)
    rules=parent.copy()
    for feat,(counts,days,paths) in bins.items():
        if len(counts)!=1 or len(days)<cfg["min_days"] or len(paths)<cfg["min_paths"]: continue
        label,n=next(iter(counts.items()))
        if n>=cfg["min_support"] and parent.get(feat,0)!=label:
            rules[feat]=label
    return rules


def evaluate(rs,b,c,filename,cfg):
    before=Counter(FP=0,FN=0,TP=0,TN=0); after=before.copy(); pairs=Counter(); pathset=set()
    with (OUT/filename).open("w",encoding="ascii",newline="") as file:
        w=csv.writer(file);w.writerow(["request_sha256","utc_day","label","frozen_block","comparison_block"])
        for key,(truth,day,path,feat) in rs:
            x=b.get(feat,0); y=c.get(feat,0); pathset.add(path)
            for count,v in ((before,x),(after,y)): count[(("TN","FP"),("FN","TP"))[truth][v]]+=1
            if x!=y: pairs["improved" if y==truth else "worsened"]+=1
            w.writerow([key,day,truth,x,y])
    mixed=(before["TN"]+before["FP"]>=cfg["min_normal_gate_and_test"] and
           before["TP"]+before["FN"]>=cfg["min_attack_gate_and_test"] and len(pathset)>=2)
    passed=(mixed and after["FP"]-before["FP"]<=cfg["max_extra_fp"] and
            after["FN"]-before["FN"]<=cfg["max_extra_fn"] and
            (after["FP"]<before["FP"] or after["FN"]<before["FN"]))
    return dict(frozen=before,comparison=after,improved=pairs["improved"],worsened=pairs["worsened"],
                coverage_ok=mixed,passes=passed,distinct_paths=len(pathset))


def policy_json(m):
    return [{"feature":list(f),"block":v} for f,v in sorted(m.items())]


def main():
    csv.field_size_limit(8_000_000)
    cfg=json.loads(PROTOCOL.read_bytes()); data=DATA.read_bytes()
    if sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()!=cfg["source_blob_sha1"]:
        raise ValueError("Source mismatch")
    OUT.mkdir(exist_ok=True)
    daily=Counter(utc_day(r["timestamp"]) for r in records() if r["timestamp"])
    dates=sorted(daily); groups={d:min(3,4*i//len(dates)) for i,d in enumerate(dates)}
    roles=cfg["roles"]
    save("time-lock.json",dict(days=groups,source_sha256=sha256(data).hexdigest(),
                               protocol_sha256=sha256(PROTOCOL.read_bytes()).hexdigest()))
    print("Source rows:",sum(daily.values()),"dates:",len(dates),flush=True)
    bins=[{} for _ in roles]; cookies=[set() for _ in roles]; invalid=Counter()
    by_day=defaultdict(Counter)
    raw=[Counter() for _ in roles]
    for r in records():
        if not r["timestamp"]:
            invalid["missing_timestamp"]+=1
            continue
        day=utc_day(r["timestamp"]); i=groups[day]
        bits=[v for k,v in r.items() if k and k.partition(" - ")[0].isdigit() and k!=NORMAL]
        if not bits or any(x not in ("0","1") for x in bits+[r[NORMAL]]) or (r[NORMAL]=="1")==("1" in bits):
            invalid[roles[i]]+=1;continue
        key,path,features=describe(r); truth=int(r[NORMAL]=="0")
        label="attack" if truth else "normal"
        raw[i][label]+=1; by_day[day][label]+=1
        raw=r["request_cookie"].strip()
        cookie=sha256(raw.encode()).digest()[:16] if raw not in ("","-","nan","None") else None
        if cookie: cookies[i].add(cookie)
        b=bins[i]
        if key not in b: b[key]=[truth,day,path,features,set()]
        elif b[key][0]!=truth: b[key][0]=-1
        if cookie: b[key][4].add(cookie)
    seen=set(); sessions=set(); parts=[]; counts={}
    for i,b in enumerate(bins):
        rs=[];stats=Counter()
        for k,(y,d,p,f,s) in b.items():
            if k in seen: stats["prior_request"]+=1
            elif y==-1: stats["conflicting_label"]+=1
            elif s & sessions: stats["prior_cookie"]+=1
            else: rs.append((k,(y,d,p,f)));stats["attack" if y else "normal"]+=1
        parts.append(rs); seen.update(b);sessions.update(cookies[i]);counts[roles[i]]=stats
    save("source-distribution.json",dict(before_dedup=dict(zip(roles,raw)),by_day=by_day))
    frozen=fit({},parts[0],cfg); candidate=fit(frozen,parts[1],cfg)
    save("rules.json",dict(baseline=policy_json(frozen),candidate=policy_json(candidate)))
    gate=evaluate(parts[2],frozen,candidate,"gate-pairs.csv",cfg)
    accepted=gate["passes"]
    save("decision.json",dict(accepted=accepted,gate=gate,rules_sha256=sha256((OUT/"rules.json").read_bytes()).hexdigest()))
    test=evaluate(parts[3],frozen,candidate if accepted else frozen,"test-pairs.csv",cfg)
    rejected_shadow=None if accepted else evaluate(parts[3],frozen,candidate,"rejected-shadow-pairs.csv",cfg)
    result=dict(source_rows=sum(daily.values())+invalid["missing_timestamp"],timestamped=sum(daily.values()),invalid_rows=invalid,counts=counts,
                recorded_dates={role:[d for d in dates if groups[d]==i] for i,role in enumerate(roles)},
                initial_rules=len(frozen),changed=sum(frozen.get(k,0)!=v for k,v in candidate.items()),
                gate=gate,accepted=accepted,test=test,rejected_candidate_shadow=rejected_shadow,
                success=accepted and test["passes"])
    save("results.json",result);print(json.dumps(result,indent=1))


if __name__=="__main__":
    main()
