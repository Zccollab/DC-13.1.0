# Spring Cloud Alibaba Nacos Example 测试执行记录

**本轮结论**　[测试计划](test-plan.md)中的阿里组件识别和多模块扫描两项目标均通过。九个应用共引入 24 个不同的阿里组件，71 条引入记录的坐标和版本均与 JAR 元数据、独立扫描和合并扫描一致。两种扫描方式的 4,332 条模块级漏洞关联一致。判定范围和限制见第 7 节。

## 0. 测试环境与 Maven 依赖基准建立

### 0.1 测试环境

| 项目 | 本次执行信息 |
|---|---|
| 批次与日期 | `run-01`，2026-12-24 完成九次独立扫描（下称单扫）及一次 ALL 合并扫描，2026-12-25 离线复核 |
| 运行环境 | Windows 11 amd64，Eclipse Adoptium JDK 25.0.5.1，Apache Maven 3.9.7 |
| 工具 | OWASP Dependency-Check（DC）CLI 13.1.0，Python 3.12.14 用于本次离线复核 |
| 扫描输入 | Maven 最终解析的 compile 和 runtime 范围 JAR，按模块保留仓库相对路径 |
| 数据来源 | 原始扫描报告、日志及退出码。十份报告的 NVD 时间戳相同，两处数据库目录及核验范围见第 5 节 |

![Windows、JDK、Maven 版本及本次测试的项目提交](../../../reports/Nacos/screenshots/基础环境.png)

### 0.2 项目版本与模块清单

Spring Cloud Alibaba `2023.0.1.2`，提交 [`6c26a49ec3f8991745a27783418529fe5b9db1f4`](../../../reports/Nacos/run-01/commit.txt)。仅扫描 Nacos Example 的 9 个应用，2 个聚合 POM 用于核对工程结构。各组完整应用名与扫描数量见第 1.6 节。

| 分支 | 组别与应用 | 数量 |
|---|---|---:|
| Config | A · 配置示例 | 1 |
| Discovery | B · Provider，E · Consumer，F · Consumer SCLB，G · Reactive Consumer，H / I · Spring Cloud Config Server / Client | 6 |
| Gateway | C · Provider，D · Gateway Discovery | 2 |

### 0.3 POM 声明与 Maven 最终解析结果对照

[初始 POM 预期](../../../reports/Nacos/run-01/Nacos-POM-expectations.csv)列出 17 个阿里组件、[49 条候选路径](../../../reports/Nacos/run-01/Nacos-POM-paths.csv)。F 组经 Discovery Starter 和 Sentinel Starter 两条路径引入同一版本的 `spring-cloud-alibaba-commons`。按模块和 Maven 坐标（`groupId:artifactId:version`）去重后，得到 48 条预期记录，均在最终解析结果中找到，版本一致。

[compare.csv](../../../reports/Nacos/run-01/compare.csv) 的 23 行均为 `Expected` 为空、`Resolved` 有值的新增传递依赖。下表按 [Maven 选中路径](../../../reports/Nacos/run-01/Alibaba-paths.csv)列出直接父节点。

| 新增组件 | 解析版本 | 直接父节点 | 模块 | 新增记录 |
|---|---|---|---|---:|
| `nacos-auth-plugin` | 2.3.2 | `nacos-client` | A–I | 9 |
| `nacos-encryption-plugin` | 2.3.2 | `nacos-client` | A–I | 9 |
| `sentinel-cluster-common-default` | 1.8.8 | `sentinel-cluster-server-default` | F | 1 |
| `sentinel-datasource-extension` | 1.8.8 | `sentinel-transport-common` | F | 1 |
| `sentinel-transport-common` | 1.8.8 | `sentinel-transport-simple-http` | F | 1 |
| `sentinel-web-adapter-common` | 1.8.8 | `sentinel-spring-webmvc-v6x-adapter` | F | 1 |
| `fastjson` | 1.2.83_noneautotype | `sentinel-transport-common` | F | 1 |

### 0.4 依赖基准确认

[九组 Maven 解析](../../../reports/Nacos/run-01/resolution-status.csv)均成功。阿里组件按坐标去重得到 **17 + 7 = 24 个组件**，按模块和坐标去重得到 **48 + 23 = 71 条引入记录**。这 23 条差异产生于建立基准阶段，不计入 DC 漏检或多报。

后续用例以 [24 个组件及其 SHA-256](../../../reports/Nacos/run-01/Alibaba-baseline.csv) 和 [71 条引入记录](../../../reports/Nacos/run-01/Alibaba-paths.csv)核对阿里组件，以 [686 条运行时输入路径](../../../reports/Nacos/run-01/input.csv)核对所有依赖。全部输入按 SHA-256 去重为 145 个 JAR。H 组的两条补充关系及来源见第 6.3 节。

## 1. TC-FUNC-001 阿里组件依赖识别完整性验证

**执行结果：通过。** 九个模块的 71 条引入记录在独立扫描和合并扫描中全部匹配。第 1.1–1.5 节以 A 模块为例展示核对过程，第 1.6 节列出全量结果。

| 样本信息 | 记录 |
|---|---|
| 测试模块 | A · `nacos-config-example` |
| 报告生成时间 | 2026-12-24 15:23:12（北京时间） |
| 扫描退出码 | `0` |

### 1.1 期望结果与通过条件

根据 [Maven 依赖树](../../../reports/Nacos/run-01/A-tree.txt) 和 [阿里组件引入路径](../../../reports/Nacos/run-01/Alibaba-paths.csv)，A 模块的运行时依赖包含 59 个 JAR。按 `groupId` 等于 `com.alibaba` 或以 `com.alibaba.` 开头筛选，得到本次重点核对的 6 个组件。

每个组件均应有对应的输入 JAR。以文件完整路径定位 DC 报告记录，再将实际文件的 SHA-256 与 Maven 导出清单、DC 报告中的散列逐一比较。6 个组件全部匹配且额外报告记录来源可解释时，本项通过。

### 1.2 执行步骤

| 步骤 | 操作 | 实际结果 |
|---|---|---|
| 1 | 从 [运行时输入清单](../../../reports/Nacos/run-01/input.csv) 和组件路径清单中筛选 A 组，核对输入文件与依赖层级 | 59 个 JAR 中有 6 个阿里组件，阿里组件最深为第 3 层，完整树最深为第 5 层 |
| 2 | 使用 DC 单独扫描 `input\A`，检查 [扫描日志](../../../reports/Nacos/run-01/dc/A/scan.log) 和 [退出码](../../../reports/Nacos/run-01/dc/A/exit-code.txt) | 退出码为 0，已生成 [HTML 报告](../../../reports/Nacos/run-01/dc/A/dependency-check-report.html) 和 [JSON 报告](../../../reports/Nacos/run-01/dc/A/dependency-check-report.json) |
| 3 | 检查 JSON 中的 `dependencies` 及 `relatedDependencies`，按路径和 SHA-256 逐一核对 | 6 个阿里组件均在主记录中匹配，未发现遗漏或散列差异 |

![DC 的 HTML 报告中 nacos-client 2.3.2 的文件路径和 SHA-256](../../../reports/Nacos/screenshots/HTML报告nacos-client.png)

### 1.3 阿里组件逐项对照

下表的版本取自 Maven 最终解析结果。“DC 存在”表示报告包含对应路径的文件记录。

| 组件（ArtifactId） | Maven 版本 | 依赖类型 | Maven 存在 | DC 存在 | SHA-256 一致 | 结果 |
|---|---|---|:---:|:---:|:---:|:---:|
| `spring-cloud-starter-alibaba-nacos-config` | 2023.0.1.2 | 直接 · 第 1 层 | 是 | 是 | 是 | 通过 |
| `spring-cloud-alibaba-commons` | 2023.0.1.2 | 传递 · 第 2 层 | 是 | 是 | 是 | 通过 |
| `spring-context-support` | 1.0.11 | 传递 · 第 2 层 | 是 | 是 | 是 | 通过 |
| `nacos-client` | 2.3.2 | 传递 · 第 2 层 | 是 | 是 | 是 | 通过 |
| `nacos-auth-plugin` | 2.3.2 | 传递 · 第 3 层 | 是 | 是 | 是 | 通过 |
| `nacos-encryption-plugin` | 2.3.2 | 传递 · 第 3 层 | 是 | 是 | 是 | 通过 |

![A 模块 6 个阿里组件的 Maven、DC 和 SHA-256 逐项核对结果](../../../reports/Nacos/screenshots/模块AMaven与DC六个组件对比.png)

### 1.4 报告数量差异说明

DC 报告包含 **72 条主记录**。其中 59 条与输入的 59 个 JAR 按完整路径和 SHA-256 一一对应，另外 13 条来自 `nacos-client-2.3.2.jar` 内部的 `META-INF/maven/**/pom.xml`。逐项读取归档中的文件并计算 SHA-256 后，13 项均与报告一致。

例如，`nacos-api` 和 `nacos-common` 以内嵌 POM 的形式出现在本次报告中。统计输入 JAR 覆盖率时，这些记录不单独计入分母或分子。

| 核对范围 | 基准数量 | 路径及 SHA-256 匹配数量 | 覆盖率 |
|---|---:|---:|---:|
| A 模块全部运行时 JAR | 59 | 59 | 100% |
| 其中的阿里组件 JAR | 6 | 6 | 100% |

### 1.5 测试结论

A 模块的 6 个阿里技术栈组件均通过文件级核对，其中包含 1 个直接依赖和 5 个传递依赖。按 [A 模块完整依赖树](../../../reports/Nacos/run-01/A-tree.json)，直接依赖共 3 个，只有 `spring-cloud-starter-alibaba-nacos-config` 属于阿里组件，另外两个是 `spring-boot-starter-web` 和 `spring-boot-starter-actuator`。

<details>
<summary>附录：使用 PowerShell 复核 6 个组件</summary>

以下命令只读取现有文件。运行后可查看每个组件的路径匹配结果及 SHA-256 一致性。

```powershell
$run = 'D:\实习\PRD-platform\reports\Nacos\run-01'
$components = @(Import-Csv "$run\Alibaba-paths.csv" -Encoding UTF8 |
    Where-Object { $_.Group -eq 'A' })
$inputs = @(Import-Csv "$run\input.csv" -Encoding UTF8 |
    Where-Object { $_.Group -eq 'A' })
$report = Get-Content "$run\dc\A\dependency-check-report.json" -Raw -Encoding UTF8 |
    ConvertFrom-Json

if ($components.Count -ne 6) { throw '请先核对 A 组基准清单' }

$records = @(foreach ($dep in $report.dependencies) {
    $dep
    if ($dep.relatedDependencies) { $dep.relatedDependencies }
})

$comparison = foreach ($item in $components) {
    $relative = $item.Path.Replace('/', '\')
    $path = Join-Path "$run\input\A" $relative
    $source = @($inputs | Where-Object { $_.Path.Replace('/', '\') -eq $relative })
    $found = @($records | Where-Object { $_.filePath -eq $path })
    $exists = Test-Path -LiteralPath $path -PathType Leaf
    $hash = if ($exists) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
    $same = $exists -and $source.Count -eq 1 -and $hash -eq $item.SHA256 -and
        $hash -eq $source[0].SHA256 -and $found.Count -gt 0 -and
        @($found | Where-Object { $_.sha256 -ne $hash }).Count -eq 0

    [PSCustomObject]@{
        ArtifactId = $item.ArtifactId
        Version    = $item.Version
        Maven      = ($source.Count -eq 1 -and $exists)
        DC         = ($found.Count -gt 0)
        SHA256     = $same
        Result     = if ($same) { '通过' } else { '待核查' }
    }
}
$comparison | Format-Table -AutoSize
```

</details>

### 1.6 TC-FUNC-001 全模块复核与合并扫描

**执行结论：通过。** 2026-12-24，使用 Dependency-Check CLI 13.1.0 完成 A–I 九个模块独立扫描及 ALL 合并扫描。九个模块中共 71 条阿里组件引入记录，涉及 24 个唯一组件。单扫和合并报告均能按路径及 SHA-256 找到全部 71 条记录。十次扫描退出码均为 0。

#### 测试基准与判定方法

- 样本为 Spring Cloud Alibaba `2023.0.1.2` 下的 Nacos Example，提交 `6c26a49`，运行批次为 `run-01`。沿用 A 组现有报告，补扫 B–I 和 ALL。十份 JSON 记录的 NVD 上次检查时间均为北京时间 2026-12-16 18:52:41。
- 从 [Maven 输入清单](../../../reports/Nacos/run-01/input.csv) 读取模块与相对路径，重新计算每个 JAR 的 SHA-256，核对 [阿里组件清单](../../../reports/Nacos/run-01/Alibaba-paths.csv) 中的阿里组件记录。筛选范围为 `com.alibaba` 及其子命名空间。
- 展开 DC JSON 的 `dependencies` 和 `relatedDependencies`，逐条匹配文件完整路径与 SHA-256。按路径统计每个模块的文件覆盖率，按 SHA-256 去重核对唯一文件覆盖率。要求输入的阿里组件全部匹配，其他报告记录均可解释。

![Maven 基准清单中的 24 个阿里组件、版本及涉及模块数](../../../reports/Nacos/screenshots/Maven解析基本依赖.png)

#### 独立扫描结果

| 组别 | 应用模块 | 输入 JAR 匹配 | 阿里组件匹配 | 报告主记录 | 内嵌 POM | 结果 |
|---|---|---:|---:|---:|---:|---|
| [A](../../../reports/Nacos/run-01/dc/A/dependency-check-report.html) | nacos-config-example | 59/59 | 6/6 | 72 | 13 | 通过 |
| [B](../../../reports/Nacos/run-01/dc/B/dependency-check-report.html) | nacos-discovery-provider-example | 59/59 | 6/6 | 72 | 13 | 通过 |
| [C](../../../reports/Nacos/run-01/dc/C/dependency-check-report.html) | nacos-gateway-provider-example | 59/59 | 6/6 | 72 | 13 | 通过 |
| [D](../../../reports/Nacos/run-01/dc/D/dependency-check-report.html) | nacos-gateway-discovery-example | 94/94 | 6/6 | 108 | 14 | 通过 |
| [E](../../../reports/Nacos/run-01/dc/E/dependency-check-report.html) | nacos-discovery-consumer-example | 80/80 | 6/6 | 93 | 13 | 通过 |
| [F](../../../reports/Nacos/run-01/dc/F/dependency-check-report.html) | nacos-discovery-consumer-sclb-example | 105/105 | 23/23 | 119 | 14 | 通过 |
| [G](../../../reports/Nacos/run-01/dc/G/dependency-check-report.html) | nacos-reactivediscovery-consumer-example | 86/86 | 6/6 | 100 | 14 | 通过 |
| [H](../../../reports/Nacos/run-01/dc/H/dependency-check-report.html) | nacos-discovery-spring-cloud-config-server-example | 77/77 | 6/6 | 90 | 13 | 通过 |
| [I](../../../reports/Nacos/run-01/dc/I/dependency-check-report.html) | nacos-discovery-spring-cloud-config-client-example | 67/67 | 6/6 | 80 | 13 | 通过 |
| **单扫合计** | **9 个模块** | **686/686** | **71/71** | **806** | **120** | **通过** |

#### 合并扫描结果

[ALL 合并报告](../../../reports/Nacos/run-01/dc/ALL/dependency-check-report.html) 有 159 条主记录，其中 145 条对应唯一 JAR，14 条为 JAR 内嵌的 POM。其余 541 个重复 JAR 路径可从关联记录中查到。按文件路径与散列复核后，686 个输入位置全部匹配。按内容去重后，145 个唯一 JAR 全部匹配。

| 核对项 | 合并扫描匹配 | 覆盖率 |
|---|---:|---:|
| 阿里组件在各模块中的引入记录 | 71/71 | 100% |
| 去重后的阿里组件 | 24/24 | 100% |
| 全部 JAR 输入路径 | 686/686 | 100% |
| 去重后的全部 JAR | 145/145 | 100% |

逐一读取原始 JAR 内对应的 POM 并核对散列。九次单扫中的 120 条及合并扫描中的 14 条额外记录均已确认来源。H 组沿用已核实的 77 个 JAR 基准，`spring-core` 和 `spring-jcl` 均已匹配。

本项验证文件级识别完整性。组件身份和版本映射见第 2 节，子树与漏洞路径见第 6 节。

#### 复核证据

![A–I 各模块及 ALL 合并扫描的输入数量、匹配数量和退出码](../../../reports/Nacos/screenshots/所有模块对比.png)

[扫描汇总](../../../reports/Nacos/run-01/TC-FUNC-001-summary.csv) · [71 条阿里组件单扫记录](../../../reports/Nacos/run-01/TC-FUNC-001-alibaba.csv) · [合并扫描阿里组件对照](../../../reports/Nacos/run-01/dc/ALL/dependency-comparison.csv) · [全部 JAR 匹配明细](../../../reports/Nacos/run-01/TC-FUNC-001-jar-evidence.csv) · [内嵌 POM 来源](../../../reports/Nacos/run-01/TC-FUNC-001-extra.csv)

在保留原始输入和所有扫描报告的情况下，可使用以下命令复核本次统计。复核脚本使用 Python 3.9 及以上版本。

```powershell
$run = 'D:\实习\PRD-platform\reports\Nacos\run-01'
$python = "$env:USERPROFILE\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if (-not (Test-Path -LiteralPath $python)) { $python = 'python' }
& $python -B "$run\verify-tc001.py"
if ($LASTEXITCODE -ne 0) { throw 'TC-FUNC-001 failed' }
Import-Csv "$run\TC-FUNC-001-summary.csv" |
    Format-Table Group,InputJARs,PathAndHash,AliOccurrences,AliPathAndHash,AliUniqueMatched,ExitCode -AutoSize
```

## 2. TC-FUNC-002 组件身份与版本准确性验证

**执行结果：通过。** 2026-12-25 复用 `run-01` 原始输入和十份 DC JSON，离线核对 24 个阿里组件的 71 条引入记录。三类核心组件全部通过，补充样本和其余阿里组件也全部一致。

### 2.1 判定方法与执行结果

逐条比较 `groupId`、`artifactId` 和 `version`。文件名或 SHA-256 相同只能确认文件匹配。若 DC 缺少明确包标识，记录为“已发现文件，组件身份待核实”，不计入身份验证通过数。

| 证据 | 核对方法 | 匹配结果 |
|---|---|---:|
| Maven 最终坐标 | 从九份依赖树提取阿里组件，与基准、模块路径和输入清单交叉核对 | 71/71 |
| JAR 元数据 | 重算实际 JAR 的 SHA-256，只读取 `META-INF/maven/<groupId>/<artifactId>/pom.properties`，避免误用内嵌依赖的元数据 | 71/71 |
| 独立扫描 PURL | 以完整路径和散列定位对应模块的主记录，逐字比较 `pkg:maven/<groupId>/<artifactId>@<version>` | 71/71 |
| 合并扫描 PURL | 24 条主路径直接核对。另 47 条关联路径分别核对路径、关联记录和主记录的散列，再读取所属主记录的 PURL | 71/71 |

合并扫描的 71 次匹配对应 **24 个主记录上的包标识**。关联路径只用于确认同一文件在各模块的位置。坐标或版本差异共 0 条。

### 2.2 核心组件及补充样本

表中两个 PURL 列按模块引入次数计数，最后一列为 ALL 的 `dependencies` 数组下标，从 0 开始。

| 样本 | Maven 组件 | 版本 | 模块 | JAR 元数据 | 单扫 PURL | 合并 PURL | 下标 |
|---|---|---|---|---:|---:|---:|---:|
| 核心 | `com.alibaba.cloud:spring-cloud-starter-alibaba-nacos-config` | 2023.0.1.2 | A | 1/1 | 1/1 | 1/1 | 136 |
| 核心 | `com.alibaba.cloud:spring-cloud-starter-alibaba-nacos-discovery` | 2023.0.1.2 | B–I | 8/8 | 8/8 | 8/8 | 137 |
| 核心 | `com.alibaba.nacos:nacos-client` | 2.3.2 | A–I | 9/9 | 9/9 | 9/9 | 61 |
| 补充 | `com.alibaba.cloud:spring-cloud-starter-alibaba-sentinel` | 2023.0.1.2 | F | 1/1 | 1/1 | 1/1 | 138 |
| 补充 | `com.alibaba.cloud:spring-cloud-alibaba-commons` | 2023.0.1.2 | A–I | 9/9 | 9/9 | 9/9 | 125 |

### 2.3 Nacos Client 的产品映射边界

[A 组报告](../../../reports/Nacos/run-01/dc/A/dependency-check-report.json)的 `dependencies[37]` 与 [ALL 报告](../../../reports/Nacos/run-01/dc/ALL/dependency-check-report.json)的 `dependencies[61]` 均给出 `pkg:maven/com.alibaba.nacos/nacos-client@2.3.2`。这与 Maven 及 JAR 内部坐标一致。

DC 同时给出 `alibaba:alibaba` 和 `alibaba:nacos` 两个候选 CPE 产品名，仅凭这些名称无法区分客户端与服务端。九份独立报告和 ALL 均未给该 Client JAR 关联漏洞，本轮没有可据此核查的 Client 命中。不能据此推断该版本没有漏洞，也不能将 Server 公告直接归给 Client。

### 2.4 复核证据

[71 条逐项对照](../../../reports/Nacos/run-01/TC-FUNC-002/identity.csv) · [差异清单（仅表头）](../../../reports/Nacos/run-01/TC-FUNC-002/differences.csv) · [执行摘要](../../../reports/Nacos/run-01/TC-FUNC-002/summary.txt) · [复核脚本](../../../reports/Nacos/run-01/TC-FUNC-002/verify-func-002.py)

`SingleRef` 和 `ALLRef` 定位原始 JSON。脚本默认将新结果写入 `TC-FUNC-002\recheck`，保留原归档。退出码非零时检查当次摘要及差异清单。

```powershell
$run = 'D:\实习\PRD-platform\reports\Nacos\run-01'
$python = "$env:USERPROFILE\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if (-not (Test-Path -LiteralPath $python)) { $python = 'python' }
& $python -B "$run\TC-FUNC-002\verify-func-002.py"
if ($LASTEXITCODE -ne 0) { throw 'TC-FUNC-002 failed' }
Import-Csv "$run\TC-FUNC-002\recheck\identity.csv" |
    Where-Object { $_.Maven -like '*:nacos-client:*' } |
    Format-Table Group,JarGAV,SingleRef,ALLRef,Status -AutoSize
```

## 3. TC-MOD-001 多模块扫描覆盖性验证

**执行结果：通过。** 对应测试计划第 4 节的步骤 1、2。复用第 1.6 节的十份报告和输入清单，不重复扫描。此项覆盖所有运行时 JAR，包括阿里组件以外的依赖。

| 验收项 | 复核结果 | 依据 |
|---|---|---|
| 应用模块覆盖 | 9/9（100%） | Config 1 个、Discovery 6 个、Gateway 2 个。每组均有依赖树、非空输入和成功的独立报告 |
| 报告生成 | 10/10 | 九次单扫及 ALL 均生成 HTML 和 JSON，退出码均为 0 |
| 输入路径覆盖 | 686/686（100%） | 单扫逐模块匹配，ALL 的 145 条主路径和 541 条关联路径覆盖全部输入 |
| 唯一 JAR 覆盖 | 145/145（100%） | 输入、独立报告并集和合并报告按 SHA-256 去重后集合一致 |
| 未解释的额外记录 | 0 | 单扫 120 条和 ALL 14 条额外记录均为已核实的内嵌 POM |

[扫描汇总](../../../reports/Nacos/run-01/TC-FUNC-001-summary.csv) · [路径与散列明细](../../../reports/Nacos/run-01/TC-FUNC-001-jar-evidence.csv) · [内嵌 POM 核对](../../../reports/Nacos/run-01/TC-FUNC-001-extra.csv)

## 4. TC-MOD-002 共享与独有依赖验证

**执行结果：通过。** A–I 九个模块共有 145 个不同的运行时 JAR。Maven 基准、独立扫描和合并扫描在 **1,305/1,305 个模块与 JAR 的组合**上归属一致。预期出现的 686 个组合全部匹配，预期缺席的 619 个组合均无记录。

| 记录项 | 本次执行信息 |
|---|---|
| 测试范围 | Nacos Example 的 A–I 九个应用模块及 ALL 合并报告 |
| 项目版本 | Spring Cloud Alibaba `2023.0.1.2`，Git 提交 `6c26a49` |
| 执行批次 | `run-01`，复用 Dependency-Check CLI 13.1.0 生成的十份报告 |
| 复核日期 | 2026-12-24 |

### 4.1 期望结果与通过条件

验证同一 JAR 在多个模块共享时能否正确归并并保留模块路径，独有 JAR 是否仅出现在预期模块，同时验证 HttpClient 两个版本在整体报告中能否各自保留。

- 以 [Maven 输入清单](../../../reports/Nacos/run-01/input.csv) 和 `input\A` 至 `input\I` 的实际运行时 JAR 为基准，按 SHA-256 区分文件内容，按模块编号和 Maven 仓库相对路径区分每次出现。基准对应提交 `6c26a49ec3f8991745a27783418529fe5b9db1f4`。
- 对每个哈希，要求 Maven、九次独立扫描、整体扫描三方的模块及路径完全一致，每条路径仅出现一次。整体报告中每个哈希只有一条 JAR 主记录，所有关联 JAR 的哈希须与主记录相同。
- 两个 HttpClient 版本应分别有独立的主记录和正确的 Maven PURL。阿里组件的 PURL 及 Nacos Client 候选 CPE 见第 2 节。

### 4.2 执行步骤

| 步骤 | 操作 | 实际结果 |
| --- | --- | --- |
| 1 | 重新计算输入目录全部 JAR 的 SHA-256，检查文件清单及模块名称 | 686 条路径与基准一致，145 个不同哈希 |
| 2 | 读取 A–I 独立报告，以扫描编号核对文件路径所属模块 | 9 份报告退出码均为 0，686 条路径全部一致 |
| 3 | 读取 ALL 的 dependencies 及 relatedDependencies，检查主记录和关联记录 | 145 条 JAR 主记录及 541 条关联路径，全部匹配 |
| 4 | 核对报告中额外的嵌入式 POM | ALL 的 159 条主记录中包含 14 条 JAR 内部 POM，已核对归档路径和内容哈希，单独计数 |
| 5 | 比较三方模块集合，检查全部应出现和不应出现的组合 | 1,305 / 1,305 一致，差异 0 |
| 6 | 抽查五个代表组件及 HttpClient 两个版本 | 7 项均通过，两个版本的哈希、PURL 和归属均可区分 |

![TC-MOD-002 复核结果：1,305 个模块与 JAR 的组合，差异为 0](../../../reports/Nacos/screenshots/共享与独有验证结果.png)

### 4.3 共享与独有依赖统计

| 范围 | 不同 JAR 数 | 在模块中出现的次数 |
| --- | ---: | ---: |
| 全部 9 个模块共享 | 47 | 423 |
| 部分模块共享（2–8 个） | 64 | 229 |
| 仅一个模块使用 | 34 | 34 |
| 合计 | 145 | 686 |

| 模块 | 应用 | 全模块共享 | 部分共享 | 独有 | Maven | 单扫 | 合并扫描 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A | nacos-config-example | 47 | 11 | 1 | 59 | 59 | 59 |
| B | nacos-discovery-provider-example | 47 | 12 | 0 | 59 | 59 | 59 |
| C | nacos-gateway-provider-example | 47 | 12 | 0 | 59 | 59 | 59 |
| D | nacos-gateway-discovery-example | 47 | 45 | 2 | 94 | 94 | 94 |
| E | nacos-discovery-consumer-example | 47 | 33 | 0 | 80 | 80 | 80 |
| F | nacos-discovery-consumer-sclb-example | 47 | 40 | 18 | 105 | 105 | 105 |
| G | nacos-reactivediscovery-consumer-example | 47 | 39 | 0 | 86 | 86 | 86 |
| H | nacos-discovery-spring-cloud-config-server-example | 47 | 18 | 12 | 77 | 77 | 77 |
| I | nacos-discovery-spring-cloud-config-client-example | 47 | 19 | 1 | 67 | 67 | 67 |

![A–I 各模块的共享与独有 JAR 数，以及 Maven、独立扫描和合并扫描的计数](../../../reports/Nacos/screenshots/各模块验证统计.png)

### 4.4 代表组件逐项对照

连续字母表示该 JAR 出现的模块。最后一列是 [ALL 合并报告](../../../reports/Nacos/run-01/dc/ALL/dependency-check-report.json) 中 `dependencies` 数组的下标，从 0 开始。

| 样本 | Maven | 单扫 | 合并扫描 | 主记录 + 关联 | 下标 |
| --- | --- | --- | --- | ---: | ---: |
| Nacos Client 2.3.2 | ABCDEFGHI | ABCDEFGHI | ABCDEFGHI | 1 + 8 | 61 |
| Nacos Discovery Starter 2023.0.1.2 | BCDEFGHI | BCDEFGHI | BCDEFGHI | 1 + 7 | 137 |
| Spring WebFlux 6.1.5 | DG | DG | DG | 1 + 1 | 152 |
| Gateway Server 4.1.2 | D | D | D | 1 + 0 | 132 |
| Sentinel Starter 2023.0.1.2 | F | F | F | 1 + 0 | 138 |
| HttpClient 4.5.13 | ABCDEFGI | ABCDEFGI | ABCDEFGI | 1 + 7 | 20 |
| HttpClient 4.5.14 | H | H | H | 1 + 0 | 21 |

![7 个样本在 Maven、独立扫描及合并扫描中的模块归属均一致](../../../reports/Nacos/screenshots/七个样板的测试.png)

### 4.5 测试结论

合并报告将每个共享 JAR 归并为一条主记录，并通过关联路径保留其余模块的归属。例如，九个模块共享的 Nacos Client 对应一条主记录和八条关联路径。34 个独有 JAR 均只出现在各自的预期模块中。HttpClient 4.5.14 仅出现在 H 模块，4.5.13 出现在其余八个模块，两者的主记录、SHA-256 和 Maven PURL 均可区分。

本次依据 Maven 基准和 DC 输入路径验证运行时 JAR 的归属与去重。ALL 报告中有 40 条 JAR 主记录缺少 PURL，其中 Spring WebFlux 在 D、G 和 ALL 中均可按路径和 SHA-256 定位。阿里组件身份见第 2 节，漏洞集合和 Maven 父子关系分别见第 5、6 节。

#### 复核证据

- [完整归属矩阵](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/module-dependency-matrix.csv)中，1 表示三方均有记录，0 表示三方均无记录。本次[差异明细](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/differences.csv)仅含表头。
- [模块统计](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/module-summary.csv) · [共享依赖](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/shared-dependencies.csv) · [独有依赖](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/unique-dependencies.csv) · [七个样本对照](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/samples.csv)
- [逐条路径及 JSON 下标](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/path-evidence.csv) · [扫描统计](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/scan-summary.csv) · [输入证据哈希](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/source-checksums.csv)

<details>
<summary>附录：复核归属矩阵并查看 Nacos Client 与 HttpClient 的原始记录</summary>

使用 Python 3.9 及以上版本和原始 `run-01` 目录运行[复核脚本](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/verify-mod-002.py)。脚本默认将结果写入 `multi-module\TC-MOD-002\recheck`，退出码 0 表示通过。

```powershell
$run = 'D:\实习\PRD-platform\reports\Nacos\run-01'
$python = "$env:USERPROFILE\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if (-not (Test-Path -LiteralPath $python)) { $python = 'python' }
& $python -B "$run\multi-module\TC-MOD-002\verify-mod-002.py" --run $run
if ($LASTEXITCODE -ne 0) { throw 'TC-MOD-002 failed' }
$report = Get-Content -LiteralPath "$run\dc\ALL\dependency-check-report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$client = $report.dependencies[61]
(@($client) + @($client.relatedDependencies)) | ForEach-Object {
    [PSCustomObject]@{
        Module = ($_.filePath -split '\\input\\')[1].Substring(0,1)
        JAR = $_.fileName
        SHA256 = $_.sha256
    }
} | Format-Table -AutoSize
$report.dependencies[20,21] | ForEach-Object {
    [PSCustomObject]@{
        JAR = $_.fileName
        Modules = ((@($_) + @($_.relatedDependencies) | Where-Object { $_.filePath } | ForEach-Object {
            ($_.filePath -split '\\input\\')[1].Substring(0,1)
        }) -join ',')
        SHA256 = $_.sha256
        PURL = $_.packages.id
    }
} | Format-List
```

</details>

## 5. TC-MOD-003 多模块漏洞扫描一致性验证

**执行结果：通过。** A–I 九个模块的独立报告与 ALL 合并报告覆盖同一批 686 条运行时 JAR 路径。按模块还原合并报告后，**4,332/4,332 条漏洞关联一致**。仅单扫出现、仅合并扫描出现、出现次数不同、漏洞对象内容不同四类差异均为 0。

| 记录项 | 本次执行信息 |
|---|---|
| 测试范围 | Nacos Example 的 A–I 九个应用模块及 ALL 合并报告 |
| 项目版本 | Spring Cloud Alibaba `2023.0.1.2`，Git 提交 `6c26a49` |
| 执行批次 | `run-01`，复用 Dependency-Check CLI 13.1.0 的十份 JSON 报告 |
| 测试日期 | 2026-12-24 |
| 数据源时间戳 | 十份报告的 NVD API 最后修改时间均为 `2026-12-16T10:17:53Z`，最后检查时间均为北京时间 2026-12-16 18:52:41 |
| 退出码 | 十次原始扫描及本次离线复核均为 `0` |

### 5.1 数据目录与可比性

[十份扫描日志的配置摘录与指纹](../../../reports/Nacos/run-01/multi-module/scan-settings.csv)显示，A 组沿用原始数据目录，后续九次扫描使用 C 盘的测试目录。

| 扫描组 | 日志中的 `data.directory` |
|---|---|
| A | `D:\实习\dependency-check-data-13.1.0\TC-COMP-004-run-01` |
| B–I、ALL | `%USERPROFILE%\Documents\ChatGPT\实习\nacos-tc001\db` |

逐份按键比较日志中记录的 49 项设置，差异仅涉及 `data.directory` 和临时目录 `data.h2.directory`。自动更新、OSS Index 和 Central Analyzer 均已关闭，已记录的分析器配置相同。十份 JSON 可核实 NVD 时间戳一致。未比对扫描时两份数据库文件的哈希，无法确认副本逐字节相同。本项据实比较十份报告的输出。

### 5.2 期望结果与通过条件

以 [Maven 输入清单](../../../reports/Nacos/run-01/input.csv) 的模块、仓库相对路径和 SHA-256 定位 JAR。项目级比较要求两种扫描得到相同的 JAR 与漏洞编号组合。模块级比较还要求每份 JAR 的漏洞来源、编号、出现次数及完整漏洞对象一致。对两侧均无漏洞记录的 JAR，同样检查路径覆盖与空集合。

### 5.3 执行步骤

| 步骤 | 操作 | 实际结果 |
|---|---|---|
| 1 | 用 [TC-MOD-002 的校验清单](../../../reports/Nacos/run-01/multi-module/TC-MOD-002/source-checksums.csv) 核验输入清单、十份报告与退出码，重算实际 JAR 的 SHA-256 | 九个模块共 686 条路径，对应 145 个不同内容的 JAR，全部匹配 |
| 2 | 展开 ALL 的主记录和关联路径，核对各路径所属模块及 SHA-256，再与对应模块的独立报告对照 | 145 条 JAR 主记录与 541 条关联路径覆盖全部输入。另有 14 条嵌入式 POM 已核实来源，均无漏洞记录 |
| 3 | 按漏洞来源和编号比较项目集合，再逐模块比较同一 JAR 的记录数和完整 JSON 对象 | 本批次漏洞来源均为 NVD。字段比较覆盖报告中实际存在的严重等级、CVSS、CWE、描述、参考链接和受影响软件等字段 |
| 4 | 重新运行复核脚本，将新生成的 CSV 与归档逐一比较 SHA-256 | 脚本返回 `PASS`，7 份 CSV 均与归档逐字节一致 |

### 5.4 项目与分模块结果

| 统计单位 | 独立扫描 | 合并扫描 | 差异 |
|---|---:|---:|---:|
| 项目内不同 CVE 编号 | 197 | 197 | 0 |
| 不同 JAR 与 CVE 组合 | 1,511 | 1,511 | 0 |
| 按模块展开的漏洞关联 | 4,332 | 4,332 | 0 |
| 两侧均无漏洞记录的 JAR 路径 | 554 | 554 | 0 |

145 个不同内容的 JAR 中有 42 个关联了漏洞。同一编号可出现在多个 JAR 上，例如 17 个 `netty-` JAR 各关联相同的 65 个 CVE，形成 1,105 个 JAR 与 CVE 组合。共享 JAR 按模块展开后还会分别计数。

| 模块 | JAR 数 | 有漏洞记录的 JAR 数 | 单扫关联数 | 合并扫描按模块还原的关联数 | 模块内不同 CVE | 差异 |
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

![TC-MOD-003 复核终端输出：A–I 九个模块的四类差异均为 0，项目级与模块级统计均匹配](../../../reports/Nacos/screenshots/漏洞统计.png)

### 5.5 代表组件逐项对照

D 模块独有的 `spring-cloud-gateway-server-4.1.2.jar` 位于 [D 模块报告](../../../reports/Nacos/run-01/dc/D/dependency-check-report.json)的 `dependencies[91]` 和 [ALL 合并报告](../../../reports/Nacos/run-01/dc/ALL/dependency-check-report.json)的 `dependencies[132]`。下表列出报告记录的编号与评分，数组下标从 0 开始。

| 编号 | 单扫严重等级 / CVSS 3.1 | 合并扫描严重等级 / CVSS 3.1 | 完整对象 |
| --- | --- | --- | --- |
| CVE-2026-47825 | HIGH / 8.6 | HIGH / 8.6 | 一致 |
| CVE-2026-47879 | HIGH / 8.7 | HIGH / 8.7 | 一致 |

共享样本 `tomcat-embed-core-10.1.19.jar` 在 A、B、C、E、F、H、I 中各有 54 条一致的关联。空集合样本 `nacos-client-2.3.2.jar` 在九个模块的两侧均无漏洞记录。

原始执行记录还保留了校验脚本的反向测试结果。在内存副本中保持总条数不变，替换一个编号并修改两条记录的字段后，脚本检出仅单扫、仅合并扫描各 1 条，内容差异 2 条。

### 5.6 测试结论

本批次十份报告覆盖全部输入路径。共享组件、独有组件和无漏洞记录的组件均已纳入对照，项目级集合与模块级漏洞内容全部一致。本结论限于本批次、NVD 时间戳和已记录分析器配置一致的十份报告。漏洞适用性、组件映射准确性和漏洞库时效性需分别验证。

#### 复核证据

- [项目汇总](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/summary.csv) · [模块统计](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/module-summary.csv) · [十份输入报告指纹](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/report-inputs.csv)
- [686 条 JAR 路径](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/jar-comparison.csv) · [1,511 个项目级组合](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/project-pairs.csv) · [4,332 条漏洞内容对照](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/vulnerability-comparison.csv) · [差异明细（仅表头）](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/vulnerability-differences.csv)
- [原始执行记录](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/TC-MOD-003-Nacos.md) · [复核脚本](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/verify-mod-003.py)

<details>
<summary>附录：重新运行一致性复核并查看原始样本</summary>

使用 Python 3.9 或以上版本。脚本默认将结果写入本用例目录下的 `recheck`。在漏洞内容对照中，`SingleJSON`、`ALLMainJSON` 和 `ALLModulePathJSON` 可定位原始记录。

```powershell
$run = 'D:\实习\PRD-platform\reports\Nacos\run-01'
$out = "$run\multi-module\TC-MOD-003"
$python = "$env:USERPROFILE\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if (-not (Test-Path -LiteralPath $python)) { $python = 'python' }
& $python -B "$out\verify-mod-003.py" --run $run
if ($LASTEXITCODE -ne 0) { throw 'TC-MOD-003 failed' }
```

从 D 和 ALL 的原始 JSON 提取 Gateway Server 的漏洞编号与评分。

```powershell
foreach ($scan in 'D','ALL') {
    $r = Get-Content -LiteralPath "$run\dc\$scan\dependency-check-report.json" -Raw -Encoding UTF8 | ConvertFrom-Json
    $r.dependencies | Where-Object { $_.fileName -eq 'spring-cloud-gateway-server-4.1.2.jar' } |
        ForEach-Object { $_.vulnerabilities } |
        Select-Object @{Name='Scan';Expression={$scan}}, source, name, severity,
            @{Name='CVSSv3';Expression={$_.cvssv3.baseScore}} | Format-Table -AutoSize
}
```

从路径对照明细提取共享样本和空集合样本。

```powershell
Import-Csv "$out\jar-comparison.csv" |
    Where-Object { $_.ArtifactId -in 'tomcat-embed-core','nacos-client' } |
    Sort-Object ArtifactId, Group |
    Format-Table Group,JAR,SingleIDs,ALLIDs,Differences,Status -AutoSize
```

</details>

## 6. TC-MOD-004 模块依赖、漏洞信息与子树完整性验证

**执行结果：通过。** 九个应用的 686 个运行时 JAR 节点均能对应输入文件、独立扫描和合并扫描记录。核验了 684 条原始父子关系和 H 模块的 2 条重建关系，4,332 条模块级漏洞关联均可反查引入路径。未映射输入、待核路径和漏洞内容差异均为 0。

| 记录项 | 本次执行信息 |
|---|---|
| 测试范围 | Nacos Example 的 Config、Discovery、Gateway 共九个应用，覆盖 compile 和 runtime 的全部解析层级 |
| 项目版本 | Spring Cloud Alibaba `2023.0.1.2`，Git 提交 `6c26a49` |
| 执行批次 | `run-01`，2026-12-24，离线复核 Dependency-Check CLI 13.1.0 的九份单扫报告和一份 ALL 报告 |
| 核验基准 | [测试计划第 4.1 节](test-plan.md) · [输入清单](../../../reports/Nacos/run-01/input.csv) · [原始报告指纹](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/report-inputs.csv) |
| 子树检视 | [打开可展开报告](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/subtrees.html) · [下载树和反向索引](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/subtrees.json) |

### 6.1 期望结果与通过条件

逐棵核对根节点、依赖坐标、深度、父子关系、作用域、类型和分类器。每个范围内 JAR 都应有可定位的扫描状态，包括零命中节点。以单扫为基准，验证合并归属、漏洞来源、编号、次数及完整记录。每个节点的下级统计应排除自身，任一命中均可追溯至对应模块和引入路径。

Maven 负责解析依赖关系，Dependency-Check 负责报告组件标识和漏洞。项目的 Python 脚本将两者按文件关联，生成反查索引和可展开的 HTML。下级关联按选中路径统计，其他引用保留指向选中节点的链接。

| 验证项 | 验收结果 | 结论 |
|---|---|---|
| TC-MOD-004-01 依赖树结构 | 9 棵树、695 个节点，H 的两条新增关系各有对应证据 | 通过 |
| TC-MOD-004-02 节点与文件关联 | 686 条路径全部匹配，未映射 0 条 | 通过 |
| TC-MOD-004-03 父子与同级节点隔离 | D 模块 Client 自身 0 条、下级 5 条，同级 Jackson Core 自身 0 条 | 通过 |
| TC-MOD-004-04 漏洞反查 | 单扫和合并扫描各 4,332 条记录均与独立路径基准一致 | 通过 |
| TC-MOD-004-05 重复引用与冲突 | 683 条重复引用与 1 条冲突均定位到选中节点，未重复计数 | 通过 |

### 6.2 执行步骤

| 步骤 | 操作 | 实际结果 |
|---|---|---|
| 1 | 逐层比对九份 Maven JSON、文本树及 verbose 选中节点 | 原始树含 684 条边，H 模块另有 2 条已核实的补充边。保留 9 个模块根，共 695 个节点 |
| 2 | 按模块及 Maven 仓库路径匹配输入，重新计算 SHA-256 | 686/686 条路径匹配，按内容去重为 145 个 JAR |
| 3 | 重跑 TC-MOD-003 校验逻辑，逐一比较七份结果与归档 | ALL 的 145 条 JAR 主记录和 541 条关联路径均已核实。单扫 120 条、ALL 14 条嵌入式 POM 单独核对归档内容，见[容器路径与散列](../../../reports/Nacos/run-01/TC-FUNC-001-extra.csv) |
| 4 | 从每个节点重新汇总后代、下级漏洞及待核数，与子树报告比对 | 686 个 JAR 节点中 132 个有命中，554 个两侧均无记录。所有子树统计一致 |
| 5 | 分别比对单扫与合并模式的反向索引，从 Maven 文本树独立还原路径，按模块、组件坐标、SHA-256、来源、编号、严重度和完整路径双向比较出现次数 | 每种模式均有 4,332 条关联，对应项目内 1,511 个 JAR 与 CVE 组合、197 个不同 CVE。两种模式分别计数 |

#### 异常数据复核

在临时目录运行[回归测试](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/test-mod-004.py)，对单扫、合并两套反查索引分别改错组件名和路径，保持散列及漏洞字段不变。再将 H 的第二条证据替换为第一条。脚本同时检出反查记录缺失与多出、重复证据和缺失证据。模拟输入不可读时也返回失败。正式报告仅使用原始输入。

脚本把可继续核对的差异汇总到 `differences.csv`，输入不可用时记录阻塞原因。失败时返回非零退出码，摘要、HTML、JSON 和统计表都标记为 `FAIL`。以下数据为本次通过批次的归档，后续复核以当次摘要为准。

### 6.3 分模块结果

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

H 的[原始 JSON](../../../reports/Nacos/run-01/H-tree.json)有 75 个依赖节点。按[补充边证据](../../../reports/Nacos/run-01/reconciliation/H-verified-edges.csv)核验 `spring-boot → spring-core → spring-jcl`，两条边分别见 [verbose 运行时树](../../../reports/Nacos/run-01/reconciliation/H-verbose-runtime.json)和[全作用域树](../../../reports/Nacos/run-01/reconciliation/H-all-scopes.json)。两个 JAR 均出现在[运行时清单](../../../reports/Nacos/run-01/reconciliation/H-runtime-list.txt)，报告使用[重建后的 H 树](../../../reports/Nacos/run-01/reconciliation/H-runtime-tree.json)。

第一条关系在 verbose 里被标记为重复省略。第二条关系在全作用域树中经过测试依赖 `spring-boot-starter-test`。两条关系结合运行时清单重建出一条有证据支持的路径，测试依赖本身未计入运行时节点。脚本逐项核对新增边、证据行和预期关系的出现次数，并校验来源文件、父路径、坐标和散列。H 的 `spring-core` 有 35 条关联，其上级汇总依赖这一重建选择。

[省略记录](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/omitted.csv)保留了 683 处重复引用和 1 处版本冲突。H 模块实际选中 HttpClient 4.5.14，省略的 4.5.13 仅保留作冲突证据。展开父节点可查看引用行号、实际选中版本和选中节点的关联数，点击链接可跳转。被省略的版本不计入扫描节点。

### 6.4 子树检视与漏洞反查

#### A、B 共享组件的不同引入路径

A 经 Config Starter，B 经 Discovery Starter 引入同一版本的 Nacos Client。两处 Client 各有 15 个下级节点，自身和选中子树下级的漏洞关联均为 0。

A 的 [verbose 第 72 行](../../../reports/Nacos/run-01/A-verbose.txt)和 B 的 [verbose 第 71 行](../../../reports/Nacos/run-01/B-verbose.txt)都保留了 Client 对 Jackson Databind 的重复引用。Maven 将 2.15.4 选在 `spring-boot-starter-json` 下，5 条关联计入该路径。D 的同一依赖则选在 Client 下，因此 D 的 Client 下级显示 5 条。比较子树时需同时查看重复引用。

![A 模块经 Config Starter 引入 Nacos Client](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/A-path.png)

![B 模块经 Discovery Starter 引入 Nacos Client](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/B-path.png)

#### D 模块的父节点、命中子节点和同级节点

在报告中搜索 `CVE-2023-35116` 可查到九条模块路径。选择 D 后，命中路径为 Gateway Discovery 应用 → Discovery Starter → Nacos Client 2.3.2 → Jackson Databind 2.15.4。原始报告记录的来源为 NVD，严重度 MEDIUM，CVSS 3.1 为 4.7，CWE-770。点击编号可读原始描述。该描述提及的版本范围截至 2.15.2，当前 JAR 为 2.15.4，本例用于验证报告关联与路径，适用性待核。

| 节点 | 本节点关联 | 下级关联 | 核对结果 |
|---|---:|---:|---|
| 父节点 `nacos-client` | 0 | 5 | 18 个后代中，5 条关联均来自 Jackson Databind |
| 子节点 `jackson-databind` | 5 | 0 | 本节点包含所查编号 |
| 同级节点 `jackson-core` | 0 | 0 | 保留原始零命中状态 |

![D 模块从 CVE 追溯至 Jackson Databind，显示完整引入路径及两份报告的原始位置](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/D-path.png)

[D 单扫报告](../../../reports/Nacos/run-01/dc/D/dependency-check-report.json)的 `dependencies[13].vulnerabilities[4]` 与 [ALL 报告](../../../reports/Nacos/run-01/dc/ALL/dependency-check-report.json)的 `dependencies[29].vulnerabilities[4]` 内容一致。D 的文件位置为后者主记录下的 `relatedDependencies[2]`，已核对路径、SHA-256 及单扫内容。

### 6.5 测试结论与证据

九棵运行时依赖树均通过结构、文件和漏洞路径核验。这里的待核数针对文件及路径归属。145 个唯一 JAR 中有 40 个缺少 PURL，14 个有多个候选 CPE，两类重叠 4 个。第 2 节已核实阿里组件的身份与版本。漏洞实际适用性需另行判定。

- [模块统计](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/module-summary.csv) · [全部节点及父子关系](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/coverage.csv) · [组件标识](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/identifiers.csv) · [未解决差异](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/differences.csv)
- [漏洞反查明细](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/finding-paths.csv) · [原始漏洞对象对照及散列](../../../reports/Nacos/run-01/multi-module/TC-MOD-003/vulnerability-comparison.csv) · [终端摘要](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/summary.txt) · [复核脚本](../../../reports/Nacos/run-01/multi-module/TC-MOD-004/verify-mod-004.py)

<details>
<summary>附录：PowerShell 复现与截图</summary>

在同一个 PowerShell 窗口依次执行。使用 Python 3.9 及以上版本，脚本根据自身位置读取本批次数据，刷新当前 004 目录下的统计、HTML 和 JSON。保留同目录的 `report-template.html` 及 002、003 的原始复核文件。

#### 1. 重新检测并显示九个模块的汇总

```powershell
$out = 'D:\实习\PRD-platform\reports\Nacos\run-01\multi-module\TC-MOD-004'
$python = "$env:USERPROFILE\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
if (-not (Test-Path -LiteralPath $python)) { $python = 'python' }
& $python -B "$out\verify-mod-004.py"
if ($LASTEXITCODE -ne 0) { throw 'TC-MOD-004 failed' }
```

只截取表格与末尾四行。已复核时可用 `Get-Content "$out\summary.txt" -Tail 4` 单独查看总计。

#### 2. 查看 A、B 两条引入路径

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

#### 3. 查看 D 的漏洞路径和父子节点计数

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

#### 4. 验证异常数据能否被检出

```powershell
& $python -B "$out\test-mod-004.py"
```

测试套件显示 `OK` 表示它确认了异常输入会得到失败结果。

</details>

## 7. 项目测试结论

**本轮 6 项用例均通过。** 对于提交 `6c26a49` 的 Nacos Example，Maven 导出的 9 个应用均完成扫描。DC 在本批次中准确识别了三个核心组件的身份和版本，合并扫描保留了各模块的文件归属。将合并结果按已核实的路径还原后，漏洞记录与独立扫描一致。

| 测试编号 | 计划对应项 | 关键结果 | 状态 |
|---|---|---|---|
| TC-FUNC-001 | 第 3 节 · 依赖识别 | 71/71 条引入记录在两种扫描中均按路径与散列匹配 | PASS |
| TC-FUNC-002 | 第 3 节 · 身份与版本 | 核心组件 3/3，全部阿里组件 24/24，三方坐标差异 0 | PASS |
| TC-MOD-001 | 第 4 节步骤 1、2 · 模块及文件覆盖 | 模块 9/9，路径 686/686，唯一 JAR 145/145，复用第 1.6 节证据 | PASS |
| TC-MOD-002 | 第 4 节步骤 3 · 共享与独有依赖 | 1,305 个模块与 JAR 组合全部一致，34 个独有 JAR 归属正确 | PASS |
| TC-MOD-003 | 第 4 节步骤 4 · 漏洞一致性 | 197 个 CVE、1,511 个 JAR 与 CVE 组合，4,332 条模块级关联差异为 0 | PASS |
| TC-MOD-004 | 第 4.1 节 · 子树与漏洞反查 | 9 棵树、695 个节点、686 条父子关系，未映射输入 0 | PASS |

### 7.1 结论适用范围

- **组件身份。** 24 个阿里组件的 PURL 均已核实。对 ALL 的 145 个唯一 JAR，40 个缺少 PURL，14 个有多个候选 CPE，重叠 4 个，合计涉及 50 个不同 JAR。文件覆盖率不能直接用作全项目组件身份准确率。
- **依赖路径。** Maven 提供依赖关系，DC 提供文件与漏洞记录，自编脚本生成可展开的子树和反查索引。H 组有 2 条关系根据多份 Maven 证据重建，相关上级统计取决于该路径选择。
- **漏洞判断。** 两处数据库的 NVD 时间戳一致，副本内容未做哈希比对。输出一致性不能证明漏洞实际适用。第 6.4 节的 Jackson Databind 样本仍待核。测试计划中的可选公告核验与已知样本回查（TC-FUNC-003、004）不计入本轮六项结果。

### 7.2 证据归档

本地版链接指向 `reports/Nacos`，其中 `run-01` 保存原始输入、十份扫描报告及复核结果。仓库忽略 `reports/`，仅提交本文会丢失本地证据链接。[GitHub 交付包](../../../reports/Nacos/Nacos-run-01-GitHub.zip)内含独立的执行记录和 `evidence/` 目录，可一并解压到仓库中未被忽略的目录。包内保留核对表和报告指纹，原始 JAR、数据库、扫描日志和大型原始报告留在本地。
