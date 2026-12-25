"""TC-MOD-003 | Compare existing Nacos run-01 reports. Python 3.9+."""
import argparse, csv, hashlib, json, re, zipfile
from collections import Counter, defaultdict
from pathlib import Path

GROUPS = 'ABCDEFGHI'
def check(ok, msg):
    if not ok:
        raise ValueError(msg)
def sha(data):
    return hashlib.sha256(data).hexdigest().upper()
def readcsv(path):
    with path.open(encoding='utf-8-sig',newline='') as f:
        return list(csv.DictReader(f))
def writecsv(path, rows, fields=None):
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields or list(rows[0]))
        w.writeheader()
        w.writerows(rows)
def canon(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
def refs(values):
    return ' | '.join(x[0] for x in values)
def parse_nodes(d,loc):
    out=defaultdict(list)
    for i,v in enumerate(d.get('vulnerabilities',[])):
        check(v.get('source') and v.get('name'),loc+' missing vulnerability ID/source')
        out[(v['source'],v['name'])].append((f'{loc}.vulnerabilities[{i}]',v))
    return out
def compare(a,b):
    if not b: return 'ONLY_SINGLE',''
    if not a: return 'ONLY_ALL',''
    if len(a)!=len(b): return 'MULTIPLICITY',''
    if Counter(canon(v) for _,v in a)==Counter(canon(v) for _,v in b):
        return 'MATCH',''
    keys={k for _,v in a+b for k in v}
    changed=[k for k in sorted(keys) if Counter(canon([k in v,v.get(k)]) for _,v in a)!=Counter(canon([k in v,v.get(k)]) for _,v in b)]
    return 'CONTENT','|'.join(changed) or 'record combination'
def main(run,out):
    run=run.resolve()
    src=run/'multi-module'/'TC-MOD-002'
    # Pin the exact inputs checked for TC-MOD-002.
    pins={r['File']:r['SHA256'] for r in readcsv(src/'source-checksums.csv')}
    def read(name):
        data=(run/name).read_bytes()
        check(sha(data)==pins[name],'Evidence changed since TC-MOD-002: '+name)
        return data
    read('input.csv')
    base={}
    bypath={}
    coord={}
    modules={}
    for r in readcsv(run/'input.csv'):
        g,h=r['Group'],r['SHA256'].upper()
        rel=Path(r['Path'])
        f=run/'input'/g/rel
        check(g in list(GROUPS) and not rel.is_absolute() and '..' not in rel.parts and f.suffix.lower()=='.jar','Invalid input')
        check((g,h) not in base and f not in bypath and sha(f.read_bytes())==h,'Invalid or duplicate input: '+str(f))
        base[g,h]=rel
        bypath[f]=(g,h)
        check(coord.setdefault(h,rel)==rel,'Ambiguous coordinates '+h)
        modules[g]=r['Module']
    check(len(base)==686 and len(coord)==145 and set(modules)==set(GROUPS),'Unexpected baseline')
    check(set(bypath)==set((run/'input').rglob('*.jar')),'Input directory changed')
    single={}
    merged={}
    unique={}
    where={}
    reports=[]
    ref=None
    for scan in [*GROUPS,'ALL']:
        path=f'dc/{scan}/dependency-check-report.json'
        raw=read(path)
        r=json.loads(raw)
        info=r['scanInfo']
        db={x['name']:x['timestamp'] for x in info['dataSource'] if x['name'].startswith('NVD API')}
        if ref is None: ref=db
        check(info['engineVersion']=='13.1.0' and db and db==ref,'Engine/data mismatch '+scan)
        check(read(f'dc/{scan}/exit-code.txt').decode('utf-8-sig').strip()=='0','Exit code '+scan)
        counts=Counter()
        seen=set()
        for i,d in enumerate(r['dependencies']):
            loc=f'dependencies[{i}]'
            root=d.get('sha256','').upper()
            records=parse_nodes(d,loc)
            for j,node in enumerate([d]+d.get('relatedDependencies',[])):
                item=loc+(f'.relatedDependencies[{j-1}]' if j else '')
                f=Path(node['filePath'])
                h=node.get('sha256','').upper()
                check(not node.get('analysisExceptions') and not node.get('suppressedVulnerabilities'),scan+item+' requires review')
                if f not in bypath:
                    m=re.fullmatch(r'(.+?\.jar)/(.+/pom\.xml)',f.as_posix(),re.I)
                    check(m and Path(m[1]) in bypath and not node.get('vulnerabilities') and not j and not d.get('relatedDependencies'),'Unmapped finding or path '+scan+item)
                    jar=Path(m[1])
                    check(scan=='ALL' or scan==bypath[jar][0],'Wrong embedded POM module')
                    with zipfile.ZipFile(jar) as z:
                        check(sha(z.read(m[2]))==h,'Embedded POM hash mismatch')
                    counts['pom']+=1
                    continue
                g,expected=bypath[f]
                check(h==root==expected and (scan=='ALL' or g==scan),'Path/hash mismatch '+scan+item)
                check((g,h) not in seen and not (j and node.get('vulnerabilities')),'Duplicate or separately annotated related path '+item)
                seen.add((g,h))
                if not j:
                    counts['main']+=1
                    if scan=='ALL':
                        check(h not in unique,'Duplicate ALL main')
                        unique[h]=records
                else:
                    counts['related']+=1
                (merged if scan=='ALL' else single)[g,h]=records
                where[scan,g,h]=item
        check(seen=={key for key in base if scan=='ALL' or key[0]==scan},'Module coverage mismatch '+scan)
        reports.append(dict(Scan=scan,Version=info['engineVersion'],NVDModified=db['NVD API Last Modified'],NVDChecked=db['NVD API Last Checked'],Date=r['projectInfo']['reportDate'],SHA256=sha(raw),MainJAR=counts['main'],Related=counts['related'],EmbeddedPOM=counts['pom']))
    check(single.keys()==merged.keys()==base.keys() and unique.keys()==coord.keys(),'Incomplete comparison')
    def identity(h):
        rel=coord[h]
        return dict(JAR=rel.name,GroupId='.'.join(rel.parts[:-3]),ArtifactId=rel.parts[-3],Version=rel.parts[-2],SHA256=h)
    pairs=defaultdict(set)
    allpairs={(h,k) for h,ids in unique.items() for k in ids}
    details=[]
    jars=[]
    summaries=[]
    for g in GROUPS:
        n=Counter()
        ids1=set()
        ids2=set()
        for _,h in sorted((k for k in base if k[0]==g),key=lambda k:base[k].name):
            a,b=single[g,h],merged[g,h]
            ids1.update(a)
            ids2.update(b)
            n['jars']+=1
            n['v1']+=int(bool(a))
            n['v2']+=int(bool(b))
            n['s']+=sum(map(len,a.values()))
            n['m']+=sum(map(len,b.values()))
            bad=0
            for k in sorted(a.keys() | b.keys()):
                x,y=a.get(k,[]),b.get(k,[])
                if x: pairs[h,k].add(g)
                status,fields=compare(x,y)
                n[status]+=1
                bad+=int(status!='MATCH')
                def scores(records):
                    return ' | '.join(', '.join(str(v[k].get('version',k))+'='+str(v[k].get('baseScore','')) for k in ('cvssv2','cvssv3','cvssv4') if k in v) for _,v in records)
                def fingerprint(records):
                    return sha(canon(sorted(canon(obj) for _,obj in records)).encode('utf-8')) if records else ''
                details.append(dict(Group=g,**identity(h),Source=k[0],Vulnerability=k[1],Status=status,ChangedFields=fields,
                    SingleSeverity='|'.join(v.get('severity','') for _,v in x),ALLSeverity='|'.join(v.get('severity','') for _,v in y),
                    SingleCVSS=scores(x),ALLCVSS=scores(y),SingleCount=len(x),ALLCount=len(y),SingleJSON=refs(x),ALLMainJSON=refs(y),ALLModulePathJSON=where['ALL',g,h],
                    SinglePayloadSHA256=fingerprint(x),ALLPayloadSHA256=fingerprint(y)))
            jars.append(dict(Group=g,**identity(h),SingleIDs=len(a),ALLIDs=len(b),Differences=bad,Status='FAIL' if bad else 'PASS',SingleJSON=where[g,g,h],ALLModulePathJSON=where['ALL',g,h]))
        summaries.append(dict(Group=g,Module=modules[g],JARs=n['jars'],WithFindings=n['v1'],ALLWithFindings=n['v2'],SingleRecords=n['s'],ALLExpanded=n['m'],SingleIDs=len(ids1),ALLIDs=len(ids2),OnlySingle=n['ONLY_SINGLE'],OnlyALL=n['ONLY_ALL'],Multiplicity=n['MULTIPLICITY'],Content=n['CONTENT'],Match=n['MATCH']))
    diff=[r for r in details if r['Status']!='MATCH']
    project=[]
    for h,k in sorted(pairs.keys()|allpairs,key=lambda t:(coord[t[0]].name,t[1])):
        a=''.join(sorted(pairs.get((h,k),set())))
        b=''.join(g for g in GROUPS if k in merged.get((g,h),{}))
        project.append(dict(**identity(h),Source=k[0],Vulnerability=k[1],SingleGroups=a,ALLGroups=b,Membership='MATCH' if a==b else 'DIFF',ALLMainJSON=refs(unique[h].get(k,[]))))
    totals=dict(Modules=len(GROUPS),Paths=len(base),DistinctJARs=len(coord),JARsWithFindings=sum(bool(x) for x in unique.values()),
        SingleRecords=sum(r['SingleRecords'] for r in summaries),ALLExpanded=sum(r['ALLExpanded'] for r in summaries),
        SinglePairs=len(pairs),ALLPairs=len(allpairs),SingleIDs=len({k for _,k in pairs}),ALLIDs=len({k for _,k in allpairs}),
        OnlySinglePairs=len(pairs.keys()-allpairs),OnlyALLPairs=len(allpairs-pairs.keys()),ModuleDifferences=len(diff),
        ZeroBoth=sum(row['ALLIDs']==row['SingleIDs']==0 for row in jars),
        Result='FAIL' if diff or pairs.keys()!=allpairs else 'PASS')
    out.mkdir(parents=True,exist_ok=True)
    for name,data in [('report-inputs',reports),('module-summary',summaries),('jar-comparison',jars),('project-pairs',project),
                      ('vulnerability-comparison',details),('summary',[totals])]:
        writecsv(out/(name+'.csv'),data)
    writecsv(out/'vulnerability-differences.csv',diff,list(details[0]))
    print('TC-MOD-003   Nacos 2023.0.1.2   DC 13.1.0')
    print('Module  JARs  Single  ALL(expanded)  Unique IDs  Single-only  ALL-only  Content  CountDiff')
    for r in summaries:
        print('{Group:>6} {JARs:5} {SingleRecords:7} {ALLExpanded:14} {SingleIDs:11} {OnlySingle:12} {OnlyALL:9} {Content:8} {Multiplicity:10}'.format(**r))
    print('Project JAR-ID pairs: {SinglePairs} / {ALLPairs}    Distinct IDs: {SingleIDs} / {ALLIDs}'.format(**totals))
    print('Module records: {SingleRecords} / {ALLExpanded}    Differences: {ModuleDifferences}    Result: {Result}'.format(**totals))
    return int(totals['Result']!='PASS')
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--out',type=Path)
    args=parser.parse_args()
    raise SystemExit(main(args.run,args.out or args.run/'multi-module'/'TC-MOD-003'/'recheck'))
