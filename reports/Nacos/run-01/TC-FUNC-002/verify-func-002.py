"""Offline identity check for Nacos run-01. Uses only the Python standard library."""
import argparse
import csv
import hashlib
import json
import re
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = HERE.parent
GROUPS = list("ABCDEFGHI")


def read(name):
    with (RUN / name).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def write(path, rows, fields=None):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields or list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def gav(row):
    return row["GroupId"], row["ArtifactId"], row["Version"]


def descendants(node):
    for child in node.get("children", []):
        yield child
        yield from descendants(child)


def baseline():
    rows = read("Alibaba-paths.csv")
    expected = Counter()
    for group in GROUPS:
        tree = json.loads((RUN / (group + "-tree.json")).read_bytes())
        for item in descendants(tree):
            if item["groupId"].split(".")[:2] == ["com", "alibaba"]:
                expected[group, item["groupId"], item["artifactId"], item["version"]] += 1
    actual = Counter((r["Group"], *gav(r)) for r in rows)
    require(len(actual) == len(rows) == 71 and actual == expected, "Maven tree/path mismatch")
    base = read("Alibaba-baseline.csv")
    require(len(base) == len({gav(r) for r in base}) == 24, "Invalid Maven baseline")
    require(Counter((g, *gav(r), r["SHA256"]) for r in base for g in r["Groups"].split())
            == Counter((r["Group"], *gav(r), r["SHA256"]) for r in rows), "Baseline mismatch")
    inputs = Counter((r["Group"], Path(r["Path"]), r["SHA256"]) for r in read("input.csv"))
    for row in rows:
        require(inputs[row["Group"], Path(row["Path"]), row["SHA256"]] == 1, row["Path"])
    return rows


def index_report(group):
    root = RUN / "dc" / group
    require((root / "exit-code.txt").read_text(encoding="utf-8-sig").strip() == "0", group)
    data = json.loads((root / "dependency-check-report.json").read_bytes())
    index = defaultdict(list)
    for i, main in enumerate(data["dependencies"]):
        ref = f"dependencies[{i}]"
        index[Path(main["filePath"])].append((main, main, ref))
        for j, child in enumerate(main.get("relatedDependencies", [])):
            index[Path(child["filePath"])].append((main, child, f"{ref}.relatedDependencies[{j}]"))
    return index


def dc_fields(index, path, digest, expected, mode, errors):
    matches = index[path]
    require(len(matches) == 1, f"{mode}: {len(matches)} records for {path}")
    main, node, ref = matches[0]
    if any(x.get("sha256", "").upper() != digest for x in (main, node)):
        errors.append(mode + " SHA256")
    ids = [p["id"] for p in main.get("packages", []) if p["id"].startswith("pkg:maven/")]
    if ids != [expected]:
        errors.append(mode + " PURL")
    return {mode + "Ref": ref, mode + "PURL": " | ".join(ids),
            mode + "CPE": " | ".join(c["id"] for c in main.get("vulnerabilityIds", [])),
            mode + "Findings": len(main.get("vulnerabilities", []))}


def check(row, reports):
    group = row["Group"]
    gid, aid, version = gav(row)
    path = RUN / "input" / group / row["Path"]
    errors = []
    digest = hashlib.sha256(path.read_bytes()).hexdigest().upper()
    if digest != row["SHA256"]:
        errors.append("Input SHA256")
    # A shaded JAR may contain many POMs. Only read the exact Maven coordinate's entry.
    key = f"META-INF/maven/{gid}/{aid}/pom.properties"
    with zipfile.ZipFile(path) as jar:
        require(jar.namelist().count(key) == 1, f"{path}: missing or duplicate {key}")
        props = jar.read(key).decode("iso-8859-1")
    values = []
    for name in ("groupId", "artifactId", "version"):
        found = re.findall(r"^" + name + r"[ \t]*=[ \t]*(.*)$", props, re.M)
        values.append(found[0].strip() if len(found) == 1 else "")
    if tuple(values) != gav(row):
        errors.append("pom.properties")
    purl = f"pkg:maven/{gid}/{aid}@{version}"
    result = dict(Group=group, Maven=":".join(gav(row)), Path=row["Path"], SHA256=digest,
                  Properties=key, JarGAV=":".join(values), ExpectedPURL=purl)
    for scan, mode in ((group, "Single"), ("ALL", "ALL")):
        result.update(dc_fields(reports[scan], path, digest, purl, mode, errors))
    result.update(Status="FAIL" if errors else "PASS", Differences=" | ".join(errors))
    return result


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    summary = out / "summary.txt"
    summary.write_text("IN PROGRESS\n", encoding="utf-8")
    try:
        rows = baseline()
        reports = {g: index_report(g) for g in GROUPS + ["ALL"]}
        details = [check(row, reports) for row in rows]
        bad = [r for r in details if r["Status"] != "PASS"]
        write(out / "identity.csv", details)
        write(out / "differences.csv", bad, list(details[0]))
        lines = ["TC-FUNC-002   Nacos run-01   " + ("FAIL" if bad else "PASS"),
                 f"Occurrences: {len(details)}   Unique GAV: {len(set(map(gav, rows)))}",
                 f"JAR metadata: {sum(r['Maven'] == r['JarGAV'] for r in details)}/{len(details)}"]
        for mode in ("Single", "ALL"):
            matched = sum(r[mode + "PURL"] == r["ExpectedPURL"] for r in details)
            related = sum(".relatedDependencies[" in r[mode + "Ref"] for r in details)
            lines.append(f"{mode} PURL: {matched}/{len(details)}   Main: {len(details)-related}   Related: {related}")
        lines.append(f"Rows with differences: {len(bad)}")
        summary.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(*lines, sep="\n")
        return int(bool(bad))
    except Exception as exc:
        summary.write_text(f"BLOCKED: {exc}\n", encoding="utf-8")
        write(out / "identity.csv", [], ["Group", "Maven", "Status", "Differences"])
        write(out / "differences.csv", [{"Status": "BLOCKED", "Differences": str(exc)}])
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE / "recheck")
    raise SystemExit(main(parser.parse_args().out))
