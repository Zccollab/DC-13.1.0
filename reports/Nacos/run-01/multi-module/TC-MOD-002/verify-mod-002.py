"""TC-MOD-002 | Python 3.9+, standard library. Read existing Maven/DC evidence only."""
import argparse, csv, json, hashlib, zipfile, re
from collections import defaultdict, Counter
from pathlib import Path
GROUPS = "ABCDEFGHI"
SAMPLES = [
    ("nacos-client-2.3.2.jar","ABCDEFGHI"),
    ("spring-cloud-starter-alibaba-nacos-discovery-2023.0.1.2.jar","BCDEFGHI"),
    ("spring-webflux-6.1.5.jar","DG"),
    ("spring-cloud-gateway-server-4.1.2.jar","D"),
    ("spring-cloud-starter-alibaba-sentinel-2023.0.1.2.jar","F"),
    ("httpclient-4.5.13.jar","ABCDEFGI"),
    ("httpclient-4.5.14.jar","H")]
def digest(data):
    return hashlib.sha256(data).hexdigest().upper()
def require(ok, msg):
    if not ok:
        raise ValueError(msg)
def rows(file):
    with file.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))
def write(file, data, keys=None):
    with file.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=keys or list(data[0]))
        w.writeheader()
        w.writerows(data)
def kind(n):
    return "全模块共享" if n==9 else "单模块独有" if n==1 else "部分模块共享"
def run_check(run, out):
    run=run.resolve()
    inputs=run/'input'
    baseline=defaultdict(dict)
    modules={}
    files={}
    def key(f):
        return str(f).casefold()
    checksums=[]
    def record(path):
        data=path.read_bytes()
        checksums.append(dict(File=path.relative_to(run).as_posix(),SHA256=digest(data)))
        return data
    record(run/'input.csv')
    for row in rows(run/'input.csv'):
        g=row['Group']
        rel=Path(row['Path'])
        h=row['SHA256'].upper()
        f=inputs/g/rel
        require(g in list(GROUPS) and not rel.is_absolute() and '..' not in rel.parts and rel.suffix.lower()=='.jar',str(f))
        require(key(f) not in files and g not in baseline[h], 'Duplicate baseline row or duplicate hash within module: '+str(f))
        require(digest(f.read_bytes())==h,'Input mismatch: '+str(f))
        require(modules.setdefault(g,row['Module'])==row['Module'],g)
        baseline[h][g]=rel
        files[key(f)]=(g,h,rel,f)
    require(set(files)=={key(f) for f in inputs.rglob('*.jar')},'JAR inventory changed')
    require((len(files),len(baseline),sorted(modules))==(686,145,list(GROUPS)),'Expected Nacos run-01 inputs')
    for g in GROUPS:
        require(record(run/f'{g}-module.txt').decode('utf-8-sig').strip().replace('\\','/')==modules[g].replace('\\','/'),g+' module mismatch')
    issues=[]
    scans=[]
    maps={s:defaultdict(list) for s in ('single','ALL')}
    mains=Counter()
    purls={}
    def issue(scan,loc,reason,detail):
        issues.append(dict(Scan=scan,Location=loc,Reason=reason,Detail=detail))
    for scan in [*GROUPS,'ALL']:
        folder=run/'dc'/scan
        report=json.loads(record(folder/'dependency-check-report.json'))
        require(record(folder/'exit-code.txt').decode('utf-8-sig').strip()=='0',scan+' exit code')
        require(report['scanInfo']['engineVersion']=='13.1.0',scan+' DC version')
        where='ALL' if scan=='ALL' else 'single'
        stats=Counter()
        for i,d in enumerate(report['dependencies']):
            root=d.get('sha256','').upper()
            if d.get('analysisExceptions'):
                issue(scan,i,'Analysis exception',d.get('filePath'))
            for j,node in enumerate([d]+d.get('relatedDependencies',[])):
                loc=f'dependencies[{i}]'+(f'.relatedDependencies[{j-1}]' if j else '')
                path=Path(node.get('filePath',''))
                h=(node.get('sha256') or '').upper()
                if key(path) not in files:
                    parts=re.fullmatch(r'(.+?\.jar)/(.+/pom\.xml)',path.as_posix(),re.I)
                    if parts and key(Path(parts[1])) in files:
                        g,_,_,jar=files[key(Path(parts[1]))]
                        with zipfile.ZipFile(jar) as z:
                            if (scan=='ALL' or g==scan) and parts[2] in z.namelist() and digest(z.read(parts[2]))==h:
                                stats['pom']+=1
                                continue
                    issue(scan,loc,'Unexpected path',str(path))
                    continue
                g,expected,rel,_=files[key(path)]
                if scan!='ALL' and scan!=g:
                    issue(scan,loc,'Wrong module',str(path))
                if h!=expected:
                    issue(scan,loc,'Path and SHA-256 mismatch',str(path))
                if j and h!=root:
                    issue(scan,loc,'Related hash differs from main',str(path))
                stats['related' if j else 'main']+=1
                if not j and scan=='ALL':
                    mains[h]+=1
                    purls[h]='|'.join(x['id'] for x in d.get('packages',[]) if x.get('id','').startswith('pkg:'))
                maps[where][h].append((g if scan=='ALL' else scan,rel,loc,root))
        scans.append(dict(Scan=scan,Module=modules.get(scan,'ALL'),MainJAR=stats['main'],RelatedJAR=stats['related'],
                          VerifiedEmbeddedPOM=stats['pom'],ReportDate=report['projectInfo']['reportDate']))
    matrix=[]
    evidence=[]
    for h,expected in baseline.items():
        rel=next(iter(expected.values()))
        result=True
        values={}
        for side,index in maps.items():
            found=index[h]
            values[side]=''.join(sorted(g for g,*_ in found))
            if Counter((g,r) for g,r,*_ in found)!=Counter(expected.items()) or any(x[3]!=h for x in found):
                issue(side,h,'Membership, path, multiplicity or parent mismatch',rel.name)
                result=False
        if mains[h]!=1:
            issue('ALL',h,'Expected exactly one main entry',str(mains[h]))
            result=False
        n=len(expected)
        row=dict(JAR=rel.name,GroupId='.'.join(rel.parts[:-3]),ArtifactId=rel.parts[-3],Version=rel.parts[-2],
                 Category=kind(n),Modules=n,Maven=''.join(sorted(expected)),DC_Single=values['single'],DC_ALL=values['ALL'],
                 Main=mains[h],Related=sum('.relatedDependencies' in a[2] for a in maps['ALL'][h]),
                 Status='PASS' if result else 'FAIL',SHA256=h,ALL_PURL=purls.get(h,''))
        for g in GROUPS:
            flag=(int(g in expected),values['single'].count(g),values['ALL'].count(g))
            row[g]='1' if flag==(1,1,1) else '0' if flag==(0,0,0) else '/'.join(map(str,flag))
            if g in expected:
                def refs(side):
                    return '|'.join(x[2] for x in maps[side][h] if x[0]==g and x[1]==expected[g])
                evidence.append(dict(Group=g,Module=modules[g],JAR=expected[g].name,Path=str(expected[g]),SHA256=h,
                                     SingleJSON=refs('single'),AllJSON=refs('ALL'),Status=row['Status']))
        matrix.append(row)
    matrix.sort(key=lambda x:(-x['Modules'],x['JAR']))
    samples=[]
    for name,groups in SAMPLES:
        matches=[x for x in matrix if x['JAR']==name]
        require(len(matches)==1 and matches[0]['Maven']==groups,'Sample baseline changed: '+name)
        row=matches[0]
        if name.startswith('httpclient-'):
            expected='pkg:maven/org.apache.httpcomponents/httpclient@'+row['Version']
            if row['ALL_PURL']!=expected:
                issue('ALL',name,'Check HttpClient version',row['ALL_PURL'])
        samples.append(row)
    summary=[]
    for g in GROUPS:
        def count(k):
            return sum(g in row['Maven'] and row['Category']==k for row in matrix)
        summary.append(dict(Group=g,Module=modules[g],SharedByAll=count(kind(9)),SharedBySome=count(kind(2)),
                            Exclusive=count(kind(1)),Maven=sum(g in row['Maven'] for row in matrix),
                            DC_Single=sum(row['DC_Single'].count(g) for row in matrix),
                            DC_ALL=sum(row['DC_ALL'].count(g) for row in matrix)))
    out.mkdir(exist_ok=True,parents=True)
    for name,data in [('module-dependency-matrix',matrix),('module-summary',summary),('path-evidence',evidence),
                      ('shared-dependencies',[x for x in matrix if x['Modules']>1]),
                      ('unique-dependencies',[x for x in matrix if x['Modules']==1]),('samples',samples),
                      ('scan-summary',scans),('source-checksums',checksums)]:
        write(out/(name+'.csv'),data)
    write(out/'differences.csv',issues,['Scan','Location','Reason','Detail'])
    print('TC-MOD-002 | Nacos 2023.0.1.2 | DC 13.1.0')
    print('Inputs:',len(files),'  Distinct JARs:',len(matrix),'  Membership cells:',len(matrix)*len(GROUPS))
    print('Shared by all:',sum(x['Modules']==9 for x in matrix),' Shared by some:',sum(1<x['Modules']<9 for x in matrix),
          ' Exclusive:',sum(x['Modules']==1 for x in matrix))
    print('ALL main JARs:',scans[-1]['MainJAR'],' Related paths:',scans[-1]['RelatedJAR'],' Embedded POMs:',scans[-1]['VerifiedEmbeddedPOM'])
    print('JAR'.ljust(63),'Maven      Single     ALL        Status')
    for x in samples:
        print(x['JAR'].ljust(63),*(x[k].ljust(10) for k in ['Maven','DC_Single','DC_ALL']),x['Status'])
    print('Differences:',len(issues),'  Result:', 'FAIL' if issues else 'PASS')
    return int(bool(issues))
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--out',type=Path)
    args=parser.parse_args()
    raise SystemExit(run_check(args.run,args.out or args.run/'multi-module'/'TC-MOD-002'/'recheck'))
