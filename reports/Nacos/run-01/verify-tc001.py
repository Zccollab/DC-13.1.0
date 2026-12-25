from pathlib import Path
from collections import defaultdict,Counter
import csv,hashlib,zipfile,json,re,sys
from datetime import datetime,timezone,timedelta
HERE=Path(__file__).resolve().parent
run=HERE
out=HERE
def rows(f):
    with (run/f).open(encoding='utf-8-sig',newline='') as stream: return list(csv.DictReader(stream))
def write(path,rs):
    with path.open("w",encoding='utf-8-sig',newline='') as s:
        w=csv.DictWriter(s,list(rs[0]));w.writeheader();w.writerows(rs)
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest().upper()
def normalize(path):return str(Path(path)).casefold()
groups="ABCDEFGHI"
records=rows('input.csv')
apps=rows('Alibaba-paths.csv')
by_path={}
for item in records:
    f=run/"input"/item["Group"]/item["Path"]
    key=normalize(f)
    assert key not in by_path
    assert digest(f)==item['SHA256']
    by_path[key]=dict(item,File=str(f))
assert set(by_path)=={normalize(p) for p in (run/'input').rglob('*.jar')}
for item in apps:
    f=normalize(run/'input'/item["Group"]/item["Path"])
    assert by_path[f]['SHA256']==item['SHA256']
    by_path[f]['Ali']=item
assert len(by_path)==686 and len(apps)==71 and len(set(a['SHA256'] for a in apps))==24
def source(g):
    return (run if g=='A' else out)/"dc"/g
def ndv(report):
    return {s["name"]:s["timestamp"] for s in report["scanInfo"]["dataSource"] if s['name'].startswith('NVD API')}
def load(g):return json.loads((source(g)/'dependency-check-report.json').read_text(encoding="utf-8-sig"))
ref=ndv(load('A'))
def inspect(g):
    root=source(g)
    r=load(g)
    assert (root/'exit-code.txt').read_text(encoding='utf-8-sig').strip()=='0'
    assert r['scanInfo']['engineVersion']=='13.1.0' and ndv(r)==ref
    assert not any(d.get('analysisExceptions') for d in r['dependencies'])
    assert not re.search(r'^ERROR\b', (root/'scan.log').read_text(encoding='utf8',errors='replace'),re.M)
    pathmap=defaultdict(list); hashes=set(); extra=[]; types=Counter()
    for i,d in enumerate(r['dependencies']):
        for j,node in enumerate([d]+d.get('relatedDependencies',[])):
            path=node.get('filePath','')
            h=(node.get('sha256') or '').upper()
            k=normalize(path)
            if k in by_path:
                assert g=='ALL' or by_path[k]['Group']==g
                pathmap[k].append((h,i,j))
                if h:hashes.add(h)
                types['main' if not j else 'related']+=1
            else:
                s=path.replace('\\','/')
                m=re.match(r'^(.*?\.jar)/(.*)$',s,re.I)
                status='review'
                if m and normalize(m[1]) in by_path:
                    with zipfile.ZipFile(m[1]) as z:
                        if m[2] in z.namelist() and hashlib.sha256(z.read(m[2])).hexdigest().upper()==h:
                            status='embedded-POM' if m[2].endswith('/pom.xml') else 'embedded'
                types[status]+=1
                extra.append(dict(Scan=g,Path=path,SHA256=h,Source=status))
    files=[(k,it) for k,it in by_path.items() if g=='ALL' or it['Group']==g]
    details=[];alibaba=[];seen=set()
    for k,it in files:
        h=it['SHA256']; matches=pathmap[k]
        exact=bool(matches) and all(m[0]==h for m in matches)
        found=h in hashes
        details.append(dict(Scan=g,Group=it['Group'],Path=it['Path'],SHA256=h,PathAndHash=exact,HashInReport=found,Location=','.join('main' if not x[2] else 'related' for x in matches),Alibaba=bool(it.get('Ali'))))
        if 'Ali' in it:
            a=it['Ali']
            alibaba.append(dict(ArtifactId=a['ArtifactId'],Version=a['Version'],Maven=True,DC=bool(matches),SHA256=exact,Result='通过' if exact else '待复核',Group=it['Group'],GroupId=a['GroupId'],Hash=h,HashInReport=found,Path=it['Path']))
    count=len(files); matched=sum(x['PathAndHash'] for x in details)
    ali_n=len(alibaba); ali_matched=sum(x['SHA256'] for x in alibaba)
    keys={x['SHA256'] for _,x in files};ali_keys={x['Hash'] for x in alibaba}
    print(g,'files',count,matched,'hash',len(keys),len(keys&hashes),'ali',ali_n,ali_matched,len(ali_keys&hashes),'top',len(r['dependencies']),types,flush=True)
    info=dict(Group=g,Project=r['projectInfo']['name'],InputJARs=count,PathAndHash=matched,UniqueJARs=len(keys),UniqueMatched=len(keys&hashes),AliOccurrences=ali_n,AliPathAndHash=ali_matched,AliUnique=len(ali_keys),AliUniqueMatched=len(ali_keys&hashes),ReportEntries=len(r['dependencies']),EmbeddedPOM=types['embedded-POM'],ExtraReview=types['review'],ExitCode=0,ReportTime=r['projectInfo']['reportDate'])
    return info,details,alibaba,extra
summary={r['Group']:r for r in rows('TC-FUNC-001-summary.csv')}
for g in list(groups)+['ALL']:
    current=inspect(g)[0]
    if {k:str(v) for k,v in current.items()} != summary[g]:
        raise ValueError('Summary changed: '+g)
print('All 10 reports match the stored summary.')
