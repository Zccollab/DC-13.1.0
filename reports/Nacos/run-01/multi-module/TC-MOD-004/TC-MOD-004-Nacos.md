# TC-MOD-004 模块依赖、漏洞信息与子树完整性验证

**执行结果：通过。** 九个应用的 686 个运行时 JAR 节点均能对应输入文件、独立扫描和合并扫描记录。核验了 684 条原始父子关系和 H 模块的 2 条重建关系，4,332 条模块级漏洞关联均可反查引入路径。未映射输入、待核路径和漏洞内容差异均为 0。

| 记录项 | 本次执行信息 |
|---|---|
| 测试范围 | Nacos Example 的 Config、Discovery、Gateway 共九个应用，覆盖 compile 和 runtime 的全部解析层级 |
| 项目版本 | Spring Cloud Alibaba `2023.0.1.2`，Git 提交 `6c26a49` |
| 执行批次 | `run-01`，2026-12-24，离线复核 Dependency-Check CLI 13.1.0 的九份单扫报告和一份 ALL 报告 |
| 核验基准 | [测试计划第 4.1 节](../../../../../05-tesing/projects_testing/Nacos/test-plan.md) · [输入清单](../../input.csv) · [原始报告指纹](../TC-MOD-003/report-inputs.csv) |
| 子树检视 | [打开可展开报告](subtrees.html) · [下载树和反向索引](subtrees.json) |

## 4.1 期望结果与通过条件

逐棵核对根节点、依赖坐标、深度、父子关系、作用域、类型和分类器。每个范围内 JAR 都应有可定位的扫描状态，包括零命中节点。以单扫为基准，验证合并归属、漏洞来源、编号、次数及完整记录。每个节点的下级统计应排除自身，任一命中均可追溯至对应模块和引入路径。

Maven 负责解析依赖关系，Dependency-Check 负责报告组件标识和漏洞。项目的 Python 脚本将两者按文件关联，生成反查索引和可展开的 HTML。下级关联按选中路径统计，其他引用保留指向选中节点的链接。

| 验证项 | 验收结果 | 结论 |
|---|---|---|
| TC-MOD-004-01 依赖树结构 | 9 棵树、695 个节点，H 的两条新增关系各有对应证据 | 通过 |
| TC-MOD-004-02 节点与文件关联 | 686 条路径全部匹配，未映射 0 条 | 通过 |
| TC-MOD-004-03 父子与同级节点隔离 | D 模块 Client 自身 0 条、下级 5 条，同级 Jackson Core 自身 0 条 | 通过 |
| TC-MOD-004-04 漏洞反查 | 单扫和合并各 4,332 条记录均与独立路径基准一致 | 通过 |
| TC-MOD-004-05 重复引用与冲突 | 683 条重复引用与 1 条冲突均定位到选中节点，未重复计数 | 通过 |

## 4.2 执行步骤

| 步骤 | 操作 | 实际结果 |
|---|---|---|
| 1 | 逐层比对九份 Maven JSON、文本树及 verbose 选中节点 | 原始树含 684 条边，H 模块另有 2 条已核实的补充边。保留 9 个模块根，共 695 个节点 |
| 2 | 按模块及 Maven 仓库路径匹配输入，重新计算 SHA-256 | 686/686 条路径匹配，按内容去重为 145 个 JAR |
| 3 | 重跑 TC-MOD-003 校验逻辑，逐一比较七份结果与归档 | ALL 的 145 条 JAR 主记录和 541 条关联路径均已核实。单扫 120 条、ALL 14 条嵌入式 POM 单独核对归档内容，见[容器路径与散列](../../TC-FUNC-001-extra.csv) |
| 4 | 从每个节点重新汇总后代、下级漏洞及待核数，与子树报告比对 | 686 个 JAR 节点中 132 个有命中，554 个两侧均无记录。所有子树统计一致 |
| 5 | 分别比对单扫与合并模式的反向索引，从 Maven 文本树独立还原路径，按模块、组件坐标、SHA-256、来源、编号、严重度和完整路径双向比较出现次数 | 每种模式均有 4,332 条关联，对应项目内 1,511 个 JAR 与 CVE 组合、197 个不同 CVE。两种模式分别计数 |

### 异常数据复核

在临时目录运行[回归测试](test-mod-004.py)，对单扫、合并两套反查索引分别改错组件名和路径，保持散列及漏洞字段不变。再将 H 的第二条证据替换为第一条。脚本同时检出反查记录缺失与多出、重复证据和缺失证据。模拟输入不可读时也返回失败。正式报告仅使用原始输入。

脚本把可继续核对的差异汇总到 `differences.csv`，输入不可用时记录阻塞原因。失败时返回非零退出码，摘要、HTML、JSON 和统计表都标记为 `FAIL`。以下数据为本次通过批次的归档，后续复核以当次摘要为准。

## 4.3 分模块结果

深度从应用根节点的 0 开始。每条父子边的终点对应一个运行时 JAR。

| 模块 | 原始边 | 补充边 | 已匹配 JAR | 最大深度 | 漏洞关联 | 待核路径 |
|---|---:|---:|---:|---:|---:|---:|
| A | 59 | 0 | 59 | 5 | 155 | 0 |
| B | 59 | 0 | 59 | 5 | 155 | 0 |
| C | 59 | 0 | 59 | 5 | 155 | 0 |
| D | 94 | 0 | 94 | 7 | 1,373 | 0 |
| E | 80 | 0 | 80 | 5 | 158 | 0 |
| F | 105 | 0 | 105 | 5 | 613 | 0 |
| G | 86 | 0 | 86 | 6 | 1,369 | 0 |
| H | 75 | 2 | 77 | 5 | 184 | 0 |
| I | 67 | 0 | 67 | 5 | 170 | 0 |
| **合计** | **684** | **2** | **686** | **7** | **4,332** | **0** |

H 的[原始 JSON](../../H-tree.json)有 75 个依赖节点。按[补充边证据](../../reconciliation/H-verified-edges.csv)核验 `spring-boot → spring-core → spring-jcl`，两条边分别见 [verbose 运行时树](../../reconciliation/H-verbose-runtime.json)和[全作用域树](../../reconciliation/H-all-scopes.json)。两个 JAR 均出现在[运行时清单](../../reconciliation/H-runtime-list.txt)，报告使用[重建后的 H 树](../../reconciliation/H-runtime-tree.json)。

第一条关系在 verbose 里被标记为重复省略。第二条关系在全作用域树中经过测试依赖 `spring-boot-starter-test`。两条关系结合运行时清单重建出一条有证据支持的路径，测试依赖本身未计入运行时节点。脚本逐项核对新增边、证据行和预期关系的出现次数，并校验来源文件、父路径、坐标和散列。H 的 `spring-core` 有 35 条关联，其上级汇总依赖这一重建选择。

[省略记录](omitted.csv)保留了 683 处重复引用和 1 处版本冲突。H 模块实际选中 HttpClient 4.5.14，省略的 4.5.13 仅保留作冲突证据。展开父节点可查看引用行号、实际选中版本和选中节点的关联数，点击链接可跳转。被省略的版本不计入扫描节点。

## 4.4 子树检视与漏洞反查

### A、B 共享组件的不同引入路径

A 经 Config Starter，B 经 Discovery Starter 引入同一版本的 Nacos Client。两处 Client 各有 15 个下级节点，自身和选中子树下级的漏洞关联均为 0。

A 的 [verbose 第 72 行](../../A-verbose.txt)和 B 的 [verbose 第 71 行](../../B-verbose.txt)都保留了 Client 对 Jackson Databind 的重复引用。Maven 将 2.15.4 选在 `spring-boot-starter-json` 下，5 条关联计入该路径。D 的同一依赖则选在 Client 下，因此 D 的 Client 下级显示 5 条。比较子树时需同时查看重复引用。

![A 模块经 Config Starter 引入 Nacos Client](A-path.png)

![B 模块经 Discovery Starter 引入 Nacos Client](B-path.png)

### D 模块的父节点、命中子节点和同级节点

在报告中搜索 `CVE-2023-35116` 可查到九条模块路径。选择 D 后，命中路径为 Gateway Discovery 应用 → Discovery Starter → Nacos Client 2.3.2 → Jackson Databind 2.15.4。原始报告记录的来源为 NVD，严重度 MEDIUM，CVSS 3.1 为 4.7，CWE-770。点击编号可读原始描述。该描述提及的版本范围截至 2.15.2，当前 JAR 为 2.15.4，本例用于验证报告关联与路径，适用性待核。

| 节点 | 本节点关联 | 下级关联 | 核对结果 |
|---|---:|---:|---|
| 父节点 `nacos-client` | 0 | 5 | 18 个后代中，5 条关联均来自 Jackson Databind |
| 子节点 `jackson-databind` | 5 | 0 | 本节点包含所查编号 |
| 同级节点 `jackson-core` | 0 | 0 | 保留原始零命中状态 |

![D 模块从 CVE 追溯至 Jackson Databind，显示完整引入路径及两份报告的原始位置](D-path.png)

[D 单扫报告](../../dc/D/dependency-check-report.json)的 `dependencies[13].vulnerabilities[4]` 与 [ALL 报告](../../dc/ALL/dependency-check-report.json)的 `dependencies[29].vulnerabilities[4]` 内容一致。D 的文件位置为后者主记录下的 `relatedDependencies[2]`，已核对路径、SHA-256 及单扫内容。

## 4.5 测试结论与证据

九棵运行时依赖树均通过结构、文件和漏洞路径核验。这里的待核数针对文件及路径归属。145 个唯一 JAR 中有 40 个缺少 PURL，14 个有多个候选 CPE，两类可能重叠。组件身份与漏洞实际适用性需另行判定。

- [模块统计](module-summary.csv) · [全部节点及父子关系](coverage.csv) · [组件标识](identifiers.csv) · [未解决差异](differences.csv)
- [漏洞反查明细](finding-paths.csv) · [原始漏洞对象对照及散列](../TC-MOD-003/vulnerability-comparison.csv) · [终端摘要](summary.txt) · [复核脚本](verify-mod-004.py)

## PowerShell 复现与截图

在同一个 PowerShell 窗口依次执行。使用 Python 3.9 及以上版本，脚本根据自身位置读取本批次数据，刷新当前 004 目录下的统计、HTML 和 JSON。保留同目录的 `report-template.html` 及 002、003 的原始复核文件。

### 1. 重新检测并显示九个模块的汇总

```powershell
$out = 'D:\实习\PRD-platform\reports\Nacos\run-01\multi-module\TC-MOD-004'
$python = "$env:USERPROFILE\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if (-not (Test-Path -LiteralPath $python)) { $python = 'python' }
& $python -B "$out\verify-mod-004.py"
if ($LASTEXITCODE -ne 0) { throw 'TC-MOD-004 failed' }
```

只截取表格与末尾四行。已复核时可用 `Get-Content "$out\summary.txt" -Tail 4` 单独查看总计。

### 2. 查看 A、B 两条引入路径

```powershell
$nodes = Import-Csv "$out\coverage.csv"
$nodes | Where-Object { $_.Group -in 'A','B' -and $_.Component -like '*:nacos-client:*' } |
    ForEach-Object {
        "[$($_.Group)] " + (($_.Path -split ' > ' | ForEach-Object { ($_ -split ':')[1] }) -join ' > ')
    }
```

用下列命令查看 A、B 被省略的引用及选中组件的实际关联数。

```powershell
Import-Csv "$out\omitted.csv" |
    Where-Object { $_.Group -in 'A','B' -and $_.Path -like '*:nacos-client:* > *:jackson-databind:*' } |
    Format-Table Group,Line,Reason,Selected,SelectedFindings -AutoSize
```

### 3. 查看 D 的漏洞路径和父子节点计数

```powershell
Import-Csv "$out\finding-paths.csv" |
    Where-Object { $_.CVE -eq 'CVE-2023-35116' -and $_.Group -eq 'D' } |
    Format-List Group,Source,CVE,Severity,CVSS,Path,Single,ALL,ALLPath
Import-Csv "$out\coverage.csv" |
    Where-Object { $_.Group -eq 'D' -and $_.Component -match ':(nacos-client|jackson-core|jackson-databind):' } |
    Format-Table Depth,Component,Own,Below,Pending -AutoSize
```

`Own` 为节点自身的关联数，`Below` 为后代关联数。用以下命令打开离线报告，选择 A 或 B 并搜索 `nacos-client`，或选择 D 并搜索 `CVE-2023-35116`，即可复现上面的三张截图。

```powershell
Invoke-Item -LiteralPath "$out\subtrees.html"
```

### 4. 验证异常数据能否被检出

```powershell
& $python -B "$out\test-mod-004.py"
```

测试套件显示 `OK` 表示它确认了异常输入会得到失败结果。
