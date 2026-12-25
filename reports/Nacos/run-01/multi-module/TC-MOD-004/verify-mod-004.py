"""TC-MOD-004. Tree construction adapted from the local nacos_subtree_report.py."""
from pathlib import Path
from collections import Counter, defaultdict
from contextlib import redirect_stdout
from io import StringIO
from tempfile import TemporaryDirectory
import runpy
from html import escape as esc
import csv
import json
import re

GROUPS = "ABCDEFGHI"


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def key(node):
    return ":".join(str(node.get(f) or "") for f in ("groupId", "artifactId", "version"))


def jar_path(node):
    artifact, version = node["artifactId"], node["version"]
    suffix = "-" + node["classifier"] if node.get("classifier") else ""
    return "/".join([node["groupId"].replace(".", "/"), artifact, version,
                     artifact + "-" + version + suffix + ".jar"])


def digest(row):
    value = row.get("sha256", "").lower()
    return value if re.fullmatch("[0-9a-f]{64}", value) else ""


def index_report(run, group):
    target = run / "dc" / group
    if (target / "exit-code.txt").read_text(encoding="utf-8-sig").strip() != "0":
        raise ValueError(f"{group} 扫描异常，请先检查日志")
    data = read_json(target / "dependency-check-report.json")
    html = (target / "dependency-check-report.html").read_text(encoding="utf-8-sig")
    anchors = {a.split("_")[1]: a for a in re.findall(r'<a name="(l\d+_[a-f0-9]+)"></a>', html)}
    main, related = defaultdict(list), defaultdict(list)
    for pos, dep in enumerate(data["dependencies"]):
        if digest(dep):
            dep["reportLink"] = f'../../dc/{group}/dependency-check-report.html#{anchors[dep["sha1"]]}'
            main[digest(dep)].append((pos, dep))
        for item in dep.get("relatedDependencies", []):
            if digest(item):
                related[digest(item)].append((pos, item))
    return main, related


def lookup(index, sha):
    main, related = index
    result = {"status": "未匹配报告文件", "findings": [], "suppressed": [], "refs": [],
              "packages": [], "cpe": []}
    if not sha:
        result["status"] = "缺输入或散列"
        return result
    refs = main.get(sha, [])
    if not refs:
        if sha in related:
            result["status"] = "仅关联文件，待核实"
            result["refs"] = [i for i, _ in related[sha]]
            result["packages"] = sorted({p["id"] for _, d in related[sha] for p in d.get("packageIds", [])})
        return result
    findings, ignored, sets = {}, {}, []
    for pos, dep in refs:
        result["refs"].append(pos)
        result["reportLink"] = dep["reportLink"]
        for field, dest in [("packages", "packages"), ("vulnerabilityIds", "cpe")]:
            result[dest].extend(p["id"] for p in dep.get(field, []))
        for field, dest in [("vulnerabilities", findings), ("suppressedVulnerabilities", ignored)]:
            for v in dep.get(field, []):
                item = {k: v.get(k) for k in ("source", "name", "severity")}
                item["cvss"] = [f'{v[f].get("version", f)}={v[f]["baseScore"]}'
                                for f in ("cvssv2", "cvssv3", "cvssv4") if "baseScore" in v.get(f, {})]
                item["cwes"] = v.get("cwes", [])
                item["description"] = v.get("description", "")
                dest[(item["source"], item["name"])] = item
        sets.append({(v.get("source"), v.get("name")) for v in dep.get("vulnerabilities", [])})
    result["findings"] = list(findings.values())
    result["suppressed"] = list(ignored.values())
    result["status"] = "报告命中" if findings else "本次未报告漏洞"
    if any(s != sets[0] for s in sets):
        result["status"] = "同散列记录不一致，待核实"
    return result


def finding_keys(result):
    return {(v["source"], v["name"]) for v in result["findings"]}


def build(run):
    files = {}
    with (run / "input.csv").open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            idx = row["Group"], row["Path"].replace("\\", "/")
            if idx in files:
                raise ValueError(f"输入路径重复 {idx}")
            files[idx] = row
    if {g for g, _ in files} != set(GROUPS):
        raise ValueError("输入清单必须包含 A 至 I 九个模块")
    combined = index_report(run, "ALL")
    used, reverse, roots = set(), [], []
    for group in GROUPS:
        single = index_report(run, group)
        derived = run / "reconciliation" / (group + "-runtime-tree.json")
        if derived.is_file() and not (run / "COMPLETE.txt").is_file():
            raise ValueError("基准尚未复核完成，不能使用补充树")
        root = read_json(derived if derived.is_file() else run / (group + "-tree.json"))
        if not root.get("children"):
            raise ValueError(f"{group} 依赖树为空")
        modules = {row["Module"].replace("\\", "/") for (g, _), row in files.items() if g == group}
        if len(modules) != 1 or next(iter(modules)).split("/")[-1] != root["artifactId"]:
            raise ValueError(f"{group} 模块与依赖树不匹配")
        root["modulePath"] = next(iter(modules))
        root["group"] = group

        def visit(node, parents):
            path = parents + [key(node)]
            node["path"] = path
            node["depth"] = len(parents)
            below, pending, descendants = set(), 0, 0
            for child in node.get("children", []):
                hits, count, size = visit(child, path)
                below |= hits
                pending += count
                descendants += size
            node["descendants"] = descendants
            node["descendantFindings"] = len(below)
            node["pendingBelow"] = pending
            own = set()
            if not parents:
                node["status"] = "模块根"
            elif node.get("type") != "jar" or node.get("scope") not in ("compile", "runtime"):
                node["status"] = "范围外，保留结构"
            else:
                idx = group, jar_path(node)
                row = files.get(idx, {})
                used.add(idx)
                sha = digest({"sha256": row.get("SHA256", "")})
                node["file"] = idx[1]
                node["sha256"] = sha
                a, b = lookup(single, sha), lookup(combined, sha)
                node["single"], node["merged"] = a, b
                good = {"报告命中", "本次未报告漏洞"}
                node["status"] = a["status"]
                if a["status"] not in good or b["status"] not in good or finding_keys(a) != finding_keys(b):
                    node["status"] += " · 需复核"
                    pending += 1
                for source, name in finding_keys(a):
                    own.add((key(node), sha, source, name))
                for mode, report in [("single", a), ("merged", b)]:
                    for v in report["findings"]:
                        reverse.append({"group": group, "mode": mode, "source": v["source"],
                                        "name": v["name"], "severity": v["severity"], "component": key(node),
                                        "sha256": sha, "path": path, "status": node["status"]})
            return below | own, pending, descendants + 1

        visit(root, [])
        roots.append(root)
    return {"modules": roots, "findingsByPath": reverse,
            "unmappedInputs": [files[k] for k in sorted(set(files) - used)]}



def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def save(path, records, fields=None):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields or list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def flatten(node, parents=()):
    yield parents, node
    for child in node.get("children", []):
        yield from flatten(child, parents + (key(node),))


def signature(node):
    parts = [node["groupId"], node["artifactId"], node["type"]]
    if node.get("classifier"):
        parts.append(node["classifier"])
    parts.append(node["version"])
    if node["scope"]:
        parts.append(node["scope"])
    return ":".join(parts)


def difference(issues, group, path, reason):
    issues.append(dict(Group=group, Path=path, Reason=reason))


def gav(token):
    parts = token.split(":")
    version = parts[3] if len(parts) == 4 else parts[-2]
    return ":".join((parts[0], parts[1], version))


def check_tree(run, root, omitted, baseline, issues):
    # The text tree supplies an independent path stack, never the report's generated node.path.
    group = root["group"]
    raw = read_json(run / f"{group}-tree.json")
    expected = [(len(p), signature(n)) for p, n in flatten(raw)]
    for kind in ("tree", "verbose"):
        selected = []
        stack = []
        lines = (run / f"{group}-{kind}.txt").read_text(encoding="utf-8-sig").splitlines()
        for number, line in enumerate(lines, 1):
            body = line.lstrip(" |+\\-")
            depth = (len(line) - len(body)) // 3
            coord = body.lstrip("(").split()[0]
            stack = stack[:depth] + [coord]
            if kind == "tree" and depth:
                check(len(stack) == depth + 1, f"Broken Maven indentation {group}:{number}")
                baseline[group, coord] = tuple(map(gav, stack))
            if "omitted for" in body:
                reason = body.split("omitted for ")[1].rstrip(")")
                omitted.append(dict(Group=group, Line=number, Reason=reason, Path=" > ".join(stack)))
            else:
                selected.append((depth, coord))
        if selected != expected:
            difference(issues, group, f"{group}-{kind}.txt", "Selected tree differs from Maven JSON")

    def edges(tree):
        return Counter((parents, signature(n)) for parents, n in flatten(tree))

    original, actual = edges(raw), edges(root)
    for parents, token in (original - actual).elements():
        difference(issues, group, " > ".join((*parents, token)), "Original Maven edge missing")
    added = actual - original
    if group != "H":
        for parents, token in added.elements():
            difference(issues, group, " > ".join((*parents, token)), "Unexpected edge")
        return len(expected) - 1
    recon = run / "reconciliation"
    verified = rows(recon / "H-verified-edges.csv")
    runtime = (recon / "H-runtime-list.txt").read_text(encoding="utf-8-sig")
    # Bind each reconstructed edge to its specific Maven source, independently of CSV order.
    specs = [
        ("org.springframework.boot:spring-boot:3.2.4", "org.springframework:spring-core:6.1.5",
         "H-verbose-runtime.json"),
        ("org.springframework:spring-core:6.1.5", "org.springframework:spring-jcl:6.1.5",
         "H-all-scopes.json"),
    ]
    expected_edges = Counter((parent, child) for parent, child, _ in specs)
    evidence_edges = Counter((r["Parent"], r["Component"]) for r in verified)
    actual_edges = Counter((parents[-1], gav(token)) for parents, token in added.elements() if parents)
    for origin, edges_found in (("evidence", evidence_edges), ("tree", actual_edges)):
        for pair in (expected_edges - edges_found).elements():
            difference(issues, "H", " > ".join(pair), f"Missing H {origin} edge")
        for pair in (edges_found - expected_edges).elements():
            difference(issues, "H", " > ".join(pair), f"Unexpected or duplicate H {origin} edge")
    for parent, child, filename in specs:
        [prefix] = [path for (g, _), path in baseline.items() if g == "H" and path[-1] == parent]
        source = read_json(recon / filename)
        candidates = [(p, n) for p, n in flatten(source) if p and p[-1] == parent and key(n) == child]
        check(len(candidates) == 1, f"H missing or ambiguous Maven evidence {child}")
        source_parents, original_node = candidates[0]
        token = signature(original_node)
        if filename == "H-verbose-runtime.json":
            check(source_parents == prefix, "H spring-boot path differs from verbose Maven tree")
        else:
            check(any(":spring-boot-starter-test:" in p for p in source_parents),
                  "H all-scopes evidence path changed")
        baseline["H", token] = prefix + (child,)
        if added[prefix, token] != 1 or token + ":" not in runtime:
            difference(issues, "H", child, "Reconstructed path or runtime signature mismatch")
        for parents, node in flatten(root):
            if parents == prefix and key(node) == child:
                node["edgeEvidence"] = filename
                node["sourcePath"] = list(source_parents) + [child]
                for row in verified:
                    if (row["Parent"], row["Component"]) != (parent, child):
                        continue
                    if (row["Group"] != "H" or row["Evidence"] != filename
                            or node["file"] != row["Path"] or node["sha256"] != row["SHA256"].lower()
                            or node["scope"] != row["Scope"]):
                        difference(issues, "H", child, "H evidence source, file, scope or SHA-256 mismatch")
    return len(expected) - 1


def validate_reports(run, folder, issues):
    # Reuse the full object comparison, including physical inputs and embedded POM checks.
    previous = run / "multi-module" / "TC-MOD-003"
    verify = runpy.run_path(str(previous / "verify-mod-003.py"))
    with TemporaryDirectory(dir=folder) as tmp:
        with redirect_stdout(StringIO()):
            result = verify["main"](run, Path(tmp))
        if result:
            for row in rows(Path(tmp) / "vulnerability-differences.csv"):
                difference(issues, row["Group"], row["JAR"], row["Vulnerability"] + " " + row["Status"])
            difference(issues, "ALL", "TC-MOD-003", "Raw vulnerability comparison failed")
        for csv_file in Path(tmp).glob("*.csv"):
            if csv_file.read_bytes() != (previous / csv_file.name).read_bytes():
                difference(issues, "ALL", csv_file.name, "TC-MOD-003 archive differs")
    return previous


def attach_references(root, omitted, issues):
    group = root["group"]
    selected = {tuple(node["path"]): node for _, node in flatten(root)}
    targets = {signature(node).rsplit(":", 1)[0]: node for _, node in flatten(root) if node["depth"]}
    for row in omitted:
        if row["Group"] != group:
            continue
        tokens = row["Path"].split(" > ")
        parent = selected.get(tuple(map(gav, tokens[:-1])))
        target_key = tokens[-1].rsplit(":", 1)[0]
        duplicate = row["Reason"] == "duplicate"
        if not duplicate:
            check(row["Reason"].startswith("conflict with "), "Unknown Maven omission")
            target_key = target_key.rsplit(":", 1)[0] + ":" + row["Reason"].split()[-1]
        target = targets.get(target_key)
        if not parent or not target:
            difference(issues, group, row["Path"], "Unresolved omitted reference")
            continue
        row.update(Selected=key(target), SelectedPath=" > ".join(target["path"]),
                   SHA256=target["sha256"], SelectedFindings=len(target["single"]["findings"]))
        # A reference is a pointer, never a second scanned node.
        parent.setdefault("references", []).append(dict(
            requested=gav(tokens[-1]), selected=key(target), line=row["Line"], duplicate=duplicate,
            target=target["id"], findings=row["SelectedFindings"], selectedPath=target["path"]))


def validate_reverse(data, detail, baseline, issues):
    for mode, field in (("single", "SingleSeverity"), ("merged", "ALLSeverity")):
        expected = Counter()
        for r in detail:
            component = ":".join(r[k] for k in ("GroupId", "ArtifactId", "Version"))
            coord = r["Group"], component, r["SHA256"].lower()
            path = baseline.get(coord, ())
            if not path:
                difference(issues, r["Group"], component, "Missing independent Maven path")
            expected[(*coord, r["Source"], r["Vulnerability"], r[field], path)] += int(
                r["SingleCount" if mode == "single" else "ALLCount"])
        actual = Counter((v["group"], v["component"], v["sha256"], v["source"], v["name"],
                          v["severity"] or "", tuple(v["path"]))
                         for v in data["findingsByPath"] if v["mode"] == mode)
        for reason, delta in (("missing", expected - actual), ("unexpected", actual - expected)):
            for item, count in delta.items():
                group, component, sha, source, cve, severity, path = item
                difference(issues, group, " > ".join(path),
                           f"{mode} {reason} x{count} {component} {sha} {source} {cve} {severity}")


def review(run, folder, issues):
    previous = validate_reports(run, folder, issues)
    baseline = {}
    jar_index = {(r["Group"], r["SHA256"].lower()): r for r in rows(previous / "jar-comparison.csv")}
    detail = rows(previous / "vulnerability-comparison.csv")
    data = build(run)
    for row in data["unmappedInputs"]:
        difference(issues, row["Group"], row["Path"], "Input without a Maven node")
    coverage, omitted, summaries, paths = [], [], [], []
    seen, unique = set(), {}
    for root in data["modules"]:
        group = root["group"]
        raw_count = check_tree(run, root, omitted, baseline, issues)
        nodes = list(flatten(root))
        hits = 0
        for parents, node in nodes:
            if node["path"] != list(parents) + [key(node)] or node["depth"] != len(parents):
                difference(issues, group, key(node), "Node path or depth mismatch")
            below = list(flatten(node))[1:]
            associations = {(key(n), n["sha256"], source, name) for _, n in below
                            for source, name in finding_keys(n["single"])}
            if (len(below) != node["descendants"] or len(associations) != node["descendantFindings"]
                    or node["pendingBelow"]):
                difference(issues, group, key(node), "Subtree count or pending state mismatch")
            if not parents:
                continue
            idx = group, node["sha256"]
            node["id"] = group + "-" + node["sha256"]
            if idx not in jar_index or idx in seen:
                difference(issues, group, key(node), "Missing or duplicate JAR")
                continue
            seen.add(idx)
            jar = jar_index[idx]
            single, merged = node["single"], node["merged"]
            if (key(node) != ":".join(jar[k] for k in ("GroupId", "ArtifactId", "Version"))
                    or node["type"] != "jar" or node["scope"] not in ("compile", "runtime")
                    or jar["Status"] != "PASS"):
                difference(issues, group, key(node), "Coordinate or scan status mismatch")
            for record, position, count in ((single, "SingleJSON", "SingleIDs"),
                                             (merged, "ALLModulePathJSON", "ALLIDs")):
                refs = [f"dependencies[{ref}]" for ref in record["refs"]]
                if refs != [jar[position].split(".")[0]] or len(record["findings"]) != int(jar[count]):
                    difference(issues, group, key(node), f"Report reference or count mismatch: {position}")
                record["fileRef"] = jar[position]
            role = "related" if ".relatedDependencies" in merged["fileRef"] else "main"
            merged["role"] = role
            hits += len(single["findings"])
            coverage.append(dict(Group=group, Depth=node["depth"], Component=key(node),
                                 Parent=parents[-1], Scope=node["scope"], Type=node["type"],
                                 Classifier=node.get("classifier", ""), File=node["file"], SHA256=idx[1],
                                 Single=single["fileRef"], ALL=merged["fileRef"], Role=role,
                                 Own=len(single["findings"]), Below=node["descendantFindings"],
                                 Descendants=node["descendants"], Pending=node["pendingBelow"],
                                 Evidence=node.get("edgeEvidence", group+"-tree.json"),
                                 Path=" > ".join(node["path"])))
            unique[idx[1]] = dict(Component=key(node), SHA256=idx[1],
                                  PURL=" | ".join(merged["packages"]), CPE=" | ".join(merged["cpe"]),
                                  CPECount=len(merged["cpe"]))
        attach_references(root, omitted, issues)
        summaries.append(dict(Group=group, RawEdges=raw_count, Added=len(nodes)-1-raw_count,
                              Edges=len(nodes)-1, Nodes=len(nodes), Depth=max(n["depth"] for _, n in nodes),
                              JARs=len(nodes)-1, Links=hits, Pending=root["pendingBelow"], Status="PASS"))
    for group, sha in set(jar_index) - seen:
        difference(issues, group, sha, "Report input absent from tree")
    if Counter(r["Reason"] for r in omitted) != Counter({"duplicate": 683, "conflict with 4.5.14": 1}):
        difference(issues, "ALL", "verbose", "Omission counts differ from run-01")

    # Project the independently parsed Maven coordinates through the original input manifest.
    manifest = {(r["Group"], Path(r["Path"]).as_posix()): r["SHA256"].lower()
                for r in rows(run / "input.csv")}
    expected_paths = {}
    for (group, token), path in baseline.items():
        parts = token.split(":")
        classifier = parts[3] if len(parts) == 6 else ""
        file = jar_path(dict(groupId=parts[0], artifactId=parts[1], version=parts[-2], classifier=classifier))
        sha = manifest[group, file]
        expected_paths[group, path[-1], sha] = path
    check(len(expected_paths) == len(manifest), "Maven path/manifest coverage")
    validate_reverse(data, detail, expected_paths, issues)
    by_jar = {(r["Group"], r["SHA256"]): r for r in coverage}
    for r in detail:
        node = by_jar.get((r["Group"], r["SHA256"].lower()))
        if not node:
            continue
        expected_path = expected_paths.get((r["Group"], node["Component"], node["SHA256"]), ())
        if node["Path"] != " > ".join(expected_path):
            difference(issues, r["Group"], node["Path"], "CSV path differs from Maven")
        paths.append(dict(Group=r["Group"], Source=r["Source"], CVE=r["Vulnerability"],
                          Severity=r["SingleSeverity"], CVSS=r["SingleCVSS"], Component=node["Component"],
                          Path=node["Path"], SHA256=node["SHA256"], Single=r["SingleJSON"],
                          ALL=r["ALLMainJSON"], ALLPath=r["ALLModulePathJSON"]))
    check(len(paths) == sum(r["Links"] for r in summaries), "Unaccounted findings")
    return data, summaries, coverage, omitted, paths, list(unique.values())

def check_samples(coverage, paths):
    components = {(r["Group"], r["Component"].split(":")[1]): r for r in coverage}
    for group, starter in (("A", "config"), ("B", "discovery")):
        client = components[group, "nacos-client"]
        check(client["Parent"].split(":")[1] == "spring-cloud-starter-alibaba-nacos-" + starter
              and client["Depth"] == 2, f"{group} Client path")
    client = components["D", "nacos-client"]
    child = components["D", "jackson-databind"]
    sibling = components["D", "jackson-core"]
    sample = [r for r in paths if r["CVE"] == "CVE-2023-35116"]
    check(Counter(r["Group"] for r in sample) == Counter(GROUPS), "CVE module coverage")
    check(all(r["Component"] == child["Component"] and r["Source"] == "NVD"
              and r["Severity"] == "MEDIUM" for r in sample), "CVE source or target")
    check(child["Parent"] == sibling["Parent"] == client["Component"]
          and client["Own"] == sibling["Own"] == 0
          and client["Below"] == child["Own"] == 5, "Parent/child separation")


def reference_html(ref):
    label = "重复引用" if ref["duplicate"] else "版本冲突，已省略"
    requested = esc(ref["requested"])
    resolved = esc(ref["selected"])
    text = f'{label} · 第 {ref["line"]} 行 · {requested}'
    if not ref["duplicate"]:
        text += f' → 选中 {resolved}'
    return (f'<div>{text}　<a href="#{ref["target"]}" class="jump">'
            f'查看选中节点 · 自身 {ref["findings"]} 条关联</a></div>')


def finding_html(hit):
    title = esc(f'{hit["source"]} · {hit["name"]} · {hit["severity"]}')
    scores = esc(" / ".join(hit["cvss"]) or "未提供")
    cwes = esc(" / ".join(hit["cwes"]) or "未提供")
    description = esc(hit["description"] or "未提供")
    return (f'<div class="finding"><button aria-expanded="false"><code>{title}</code></button>'
            f'<p hidden>CVSS {scores}　·　{cwes}<br>{description}</p></div>')


def branch(node):
    depth = node["depth"]
    name = esc(node["artifactId"])
    version = esc(node["version"])
    label = f'{node["group"]} · ' if not depth else ""
    hits = node.get("single", {}).get("findings", [])
    status = f'本节点 {len(hits)}' if depth else "模块根"
    style = "hit" if hits else ""
    references = node.get("references", [])
    if "sourcePath" in node:
        label += "重建 · "
    anchor = node["id"] if depth else node["group"]
    rows_html = [f'<details id="{anchor}" class="level{depth}"><summary><strong>{label}{name}</strong> {version}'
                 f'<span class="{style}">{status}</span>选中下级 {node["descendants"]} 个节点 · '
                 f'{node["descendantFindings"]} 条关联 · 待核 {node["pendingBelow"]}</summary>',
                 '<p class="path">' + esc(" → ".join(node["path"])) + '</p>']
    if references:
        rows_html.append('<div class="refs">' + "".join(map(reference_html, references)) + '</div>')
    if depth:
        rows_html.append('<p>' + esc(node["scope"] + " · " + node["file"]) + '</p>')
        rows_html.append('<p>SHA-256　' + node["sha256"] + '</p>')
        if "edgeEvidence" in node:
            rows_html.append('<p>H 模块重建边 · ' + esc(node["edgeEvidence"]) + ' · 原证据路径 '
                             + esc(" → ".join(node["sourcePath"])) + '</p>')
        for mode, title in (("single", "单扫"), ("merged", "合并")):
            record = node[mode]
            if record.get("role") == "related":
                title += "（关联路径已核验）"
            rows_html.append(f'<p><a href="{esc(record["reportLink"])}" target="_blank" rel="noopener">'
                             + esc(title + "原报告") + '</a> · '
                             + esc(f'{record["status"]} · {len(record["findings"])} 条 · ' + record["fileRef"])
                             + '</p>')
        for field, title in (("packages", "PURL"), ("cpe", "CPE")):
            rows_html.append('<p>' + title + '　' + esc("，".join(node["single"][field]) or "未提供") + '</p>')
        if hits:
            rows_html.append('<div class="findings">' + "".join(map(finding_html, hits)) + '</div>')
    rows_html.extend(branch(n) for n in node.get("children", []))
    return "".join(rows_html) + "</details>"


def render(data, summaries):
    template = Path(__file__).with_name("report-template.html").read_text(encoding="utf-8")
    groups = "".join(f'<option value="{r["Group"]}">{r["Group"]}</option>' for r in summaries)
    overview = (f'全量复核通过　 ·　{len(summaries)} 棵树　 ·　'
                f'{sum(r["Edges"] for r in summaries)} 条父子关系　 ·　'
                f'{sum(r["Links"] for r in summaries):,} 条单扫关联　 ·　'
                f'未映射 {len(data["unmappedInputs"])}　 ·　待核 {sum(r["Pending"] for r in summaries)}')
    return template.replace("<!--overview-->", overview).replace("<!--groups-->", groups).replace(
        "<!--trees-->", "".join(branch(root) for root in data["modules"]))


def publish_success(stage, result):
    data, summaries, coverage, omitted, paths, identities = result
    totals = Counter(r["Role"] for r in coverage)
    evidence = [
        "TC-MOD-004   Nacos Example   run-01   Dependency-Check 13.1.0",
        "Group   Raw   Added  Edges  JARs  Depth  CVE links  Pending  Status",
    ]
    for r in summaries:
        evidence.append("  {Group}   {RawEdges:4}   {Added:4}   {Edges:4}  {JARs:4}  {Depth:4}  "
                        "{Links:8}   {Pending:5}     {Status}".format(**r))
    evidence.extend([
        f'Trees: {len(summaries)}/9   Nodes (incl. roots): {len(coverage)+len(summaries)}   '
        f'Edges: {len(coverage)}   Unmapped: {len(data["unmappedInputs"])}',
        f'ALL: {totals["main"]} main + {totals["related"]} verified related   '
        f'No findings: {sum(r["Own"] == 0 for r in coverage)}',
        f'CVE IDs: {len(set(r["CVE"] for r in paths))}   Links per mode: {len(paths)}   '
        'Differences: 0   PASS',
        f'Reference only: {sum(r["Reason"] == "duplicate" for r in omitted)} duplicates, '
        f'{sum(r["Reason"] != "duplicate" for r in omitted)} conflict. Reverse paths verified in both modes.',
    ])
    html = render(data, summaries)
    for name, items in (("module-summary", summaries), ("coverage", coverage),
                        ("omitted", omitted), ("finding-paths", paths), ("identifiers", identities)):
        save(stage / (name + ".csv"), items)
    (stage / "subtrees.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    (stage / "subtrees.html").write_text(html, encoding="utf-8")
    return "\n".join(evidence)


def execute(run, folder):
    issues = []
    with TemporaryDirectory(dir=folder) as tmp:
        stage = Path(tmp)
        try:
            result = review(run, folder, issues)
            check_samples(result[2], result[4])
            if not issues:
                summary = publish_success(stage, result)
        except Exception as exc:
            # Structural or I/O failures block dependent checks. Preserve earlier diagnostics.
            difference(issues, "RUN", str(getattr(exc, "filename", "") or ""), f"{type(exc).__name__}: {exc}")
        if issues:
            summary = f"TC-MOD-004   FAIL   Differences: {len(issues)}   See differences.csv"
            (stage / "subtrees.html").write_text(
                '<meta charset="utf-8"><h1>' + summary + '</h1><a href="differences.csv">差异明细</a>',
                encoding="utf-8")
            (stage / "subtrees.json").write_text(json.dumps({"status": "FAIL", "differences": issues}),
                                                 encoding="utf-8")
            for name in ("module-summary", "coverage", "omitted", "finding-paths", "identifiers"):
                save(stage / (name + ".csv"), [{"Status": "FAIL", "Details": "differences.csv"}])
        save(stage / "differences.csv", issues, ["Group", "Path", "Reason"])
        (stage / "summary.txt").write_text(summary + "\n", encoding="utf-8")
        # Publish summary last, so a partially replaced set never reports a fresh PASS.
        (folder / "summary.txt").write_text("TC-MOD-004   UPDATING\n", encoding="utf-8")
        for file in sorted(stage.iterdir(), key=lambda p: p.name == "summary.txt"):
            file.replace(folder / file.name)
    print(summary)
    return int(bool(issues))


if __name__ == "__main__":
    folder = Path(__file__).resolve().parent
    raise SystemExit(execute(folder.parents[1], folder))
