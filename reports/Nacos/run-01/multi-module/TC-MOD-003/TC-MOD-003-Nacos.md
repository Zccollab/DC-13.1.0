# TC-MOD-003 多模块漏洞扫描一致性验证

**结果：通过（PASS）**　运行批次 `run-01`　测试日期 2026-12-24

Spring Cloud Alibaba 2023.0.1.2 的 Nacos Example 包含 9 个应用模块。本次复用 OWASP Dependency-Check 13.1.0 的 9 份独立扫描报告和 1 份整体扫描报告。按模块还原整体报告后，4,332 条漏洞关联全部对应，漏洞记录各字段的差异为 0。

## 测试范围与判定标准

验证相同输入在分模块扫描和整体扫描中是否得到相同的漏洞结果，重点检查共享 JAR 归并后是否遗漏、增加或错配漏洞。要求项目级 JAR 与漏洞编号组合双向差集为空，且每个模块内的 JAR、漏洞来源、编号、出现次数及完整漏洞对象一致。

| 统计单位 | 分模块报告 | 整体报告 | 差异 |
| --- | ---: | ---: | ---: |
| 项目内不同 CVE 编号 | 197 | 197 | 0 |
| 不同 JAR 与 CVE 组合 | 1,511 | 1,511 | 0 |
| 模块、JAR 与 CVE 组合 | 4,332 | 4,332 | 0 |
| 模块内两侧均无漏洞记录的 JAR 路径 | 554 | 554 | 0 |

共 145 个不同内容的运行时 JAR，其中 42 个在报告中关联了漏洞。共享 JAR 在不同模块分别计数，同一 CVE 也可被关联到多个 JAR。例如报告中有 17 个文件名以 `netty-` 开头的 JAR，每个均关联同一组 65 个 CVE。按 JAR 统计产生 1,105 条关联，按编号去重后为 65 个。对外汇报时应说明计数单位。

## 执行步骤与证据

1. 核对 TC-MOD-002 的源文件校验清单、Maven 的 `input.csv` 和实际 JAR 内容。核验 10 份 JSON 报告与退出码，均为原有批次，退出码均为 0。报告记录的 NVD API Last Modified 为 `2026-12-16T10:17:53Z`，Last Checked 为 `2026-12-16T18:52:41+08`，十份一致。
2. 从分模块报告按扫描编号读取 686 条 JAR 路径。整体报告含 145 条 JAR 主记录、541 条关联路径，另有 14 条已核验且不含漏洞记录的嵌入式 POM。先验证每条关联路径及其 SHA-256 与主记录、基准一致，再将主记录的漏洞关联回对应模块。
3. 根据已验证的 Maven 仓库相对路径保留 GroupId、ArtifactId、版本及文件名。用 SHA-256 区分 JAR 内容，用来源与编号区分漏洞。本批次全部来自 NVD。分别比较项目级集合和各模块内的集合，保留模块内同一编号的重复次数。
4. 对同一模块、同一 JAR 和同一漏洞编号，对完整漏洞对象按 JSON 键名排序后逐项比较。忽略外层漏洞列表的排列顺序，保留对象中数组的原始顺序。检查范围包括严重等级、CVSS 各版本、CWE、描述、参考链接和受影响软件等实际存在的字段。
5. 对无命中 JAR 同样比对两侧空集合。对比结果中，仅分扫存在、仅整扫存在、重复次数不同、内容不一致四类差异均为 0。

## 分模块结果

| 模块 | JAR 数 | 有漏洞记录的 JAR 数 | 分扫关联数 | 整扫归回关联数 | 模块内不同 CVE | 差异 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 59 | 7 | 155 | 155 | 98 | 0 |
| B | 59 | 7 | 155 | 155 | 98 | 0 |
| C | 59 | 7 | 155 | 155 | 98 | 0 |
| D | 94 | 28 | 1,373 | 1,373 | 127 | 0 |
| E | 80 | 10 | 158 | 158 | 101 | 0 |
| F | 105 | 17 | 613 | 613 | 166 | 0 |
| G | 86 | 26 | 1,369 | 1,369 | 125 | 0 |
| H | 77 | 18 | 184 | 184 | 113 | 0 |
| I | 67 | 12 | 170 | 170 | 111 | 0 |

## 内容复核样本

D 模块独有的 `spring-cloud-gateway-server-4.1.2.jar` 对应分扫报告的 `dependencies[91]` 与整体报告的 `dependencies[132]`，下标从 0 开始。下表仅转录本次 DC 报告。

| 编号 | 分扫严重等级 / CVSS 3.1 | 整扫严重等级 / CVSS 3.1 | 完整对象 |
| --- | --- | --- | --- |
| CVE-2026-47825 | HIGH / 8.6 | HIGH / 8.6 | 一致 |
| CVE-2026-47879 | HIGH / 8.7 | HIGH / 8.7 | 一致 |

共享样本 `tomcat-embed-core-10.1.19.jar` 在 A、B、C、E、F、H、I 中各有 54 条一致的关联。空集合样本 `nacos-client-2.3.2.jar` 在九个模块的两侧均无漏洞记录。

**校验脚本自测**。仅在内存中对 D 报告的副本替换一个编号，并分别修改一条严重等级和一条描述，保持总数量不变。脚本返回失败，检出仅分扫、仅整扫各 1 条，字段变化 2 条。自测未改动原始报告，模拟差异未计入正式结果。

## 复核与截图

使用 Python 3.9 或以上版本。保留原始 run-01、TC-MOD-002 的 `multi-module\TC-MOD-002\source-checksums.csv` 和与其匹配的十份报告。脚本将复核输出写到本用例下的 `recheck` 子目录。

### 截图 1　全量验证与差异统计

```powershell
$run = 'D:\实习\PRD-platform\reports\Nacos\run-01'
$out = "$run\multi-module\TC-MOD-003"
python "$out\verify-mod-003.py" --run $run
```

### 截图 2　从原始报告核对独有组件的漏洞内容

```powershell
foreach ($scan in 'D','ALL') {
    $r = Get-Content -LiteralPath "$run\dc\$scan\dependency-check-report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $r.dependencies | Where-Object { $_.fileName -eq 'spring-cloud-gateway-server-4.1.2.jar' } |
        ForEach-Object { $_.vulnerabilities } |
        Select-Object @{Name='Scan';Expression={$scan}}, source, name, severity,
            @{Name='CVSSv3';Expression={$_.cvssv3.baseScore}} | Format-Table -AutoSize
}
```

### 截图 3　共享组件与空集合

```powershell
Import-Csv "$out\jar-comparison.csv" |
    Where-Object { $_.ArtifactId -in 'tomcat-embed-core','nacos-client' } |
    Sort-Object ArtifactId, Group |
    Format-Table Group,JAR,SingleIDs,ALLIDs,Differences,Status -AutoSize
```

## 文件索引与结论边界

- [项目汇总](summary.csv) · [模块统计](module-summary.csv) · [输入报告指纹](report-inputs.csv)
- [686 条 JAR 路径](jar-comparison.csv) · [1,511 个项目级组合](project-pairs.csv)
- [4,332 条内容对照](vulnerability-comparison.csv) · [差异明细](vulnerability-differences.csv)（本次仅表头）
- [复核脚本](verify-mod-003.py)。内容对照中的 SingleJSON、ALLMainJSON 和 ALLModulePathJSON 指向对应报告中的原始位置。PayloadSHA256 为规范化后同键漏洞记录集合的哈希，与 JAR 本身的 SHA-256 分开记录。

本次通过表明同批数据下两种扫描方式输出一致。模块归属依据已验证的输入路径还原。两种方式可能共享同一组件映射偏差，尤其应复核多个子组件共同命中相同 CVE 集合的情况。未验证实际可利用性、漏洞库时效性或全部 PURL/CPE 的准确性。
