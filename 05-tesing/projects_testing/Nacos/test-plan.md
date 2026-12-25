# Spring Cloud Alibaba Nacos Example 测试计划

**目标**　阿里技术栈适配测试和多模块项目扫描验证  
**工具**　OWASP Dependency-Check 13.1.0　　**计划编号**　TP-NACOS-01　　**版本**　1.4  
**计划日期**　2026-12-24　　**复核日期**　2026-12-25　　**状态**　已执行，6 项测试通过

[测试用例](test-case.md) · [测试执行记录](test-executions.md)

## 1. 验收范围

| 验收目标 | 要回答的问题 | 主要证据 |
|---|---|---|
| 阿里技术栈适配 | DC 能否识别全部阿里组件，准确报告 Nacos 两种 Starter、Client 等组件的身份与版本？ | Maven 依赖树、JAR 元数据、DC JSON 中的文件散列和包标识 |
| 多模块项目扫描 | 同时扫描 9 个应用模块的运行时依赖时，共享和独有的 JAR 是否都能被识别？合并后是否出现无法解释的结果差异？ | 模块清单、输入文件清单、9 份单扫报告和 1 份合并报告 |
| 依赖子树与漏洞反查 | 能否展开各模块的完整运行时依赖子树，查看节点扫描结果，并从漏洞反查引入路径？ | Maven 依赖树、节点对照表、漏洞反查索引 |

这里的适配指静态依赖分析。Maven 负责解析多模块工程中的运行时依赖，DC CLI 调用 Core 扫描导出的 JAR。结果只覆盖这一流程，不能据此声称 DC 能直接从源码自动解析所有 Maven 子模块。无需启动 Nacos Server 或调用注册发现、配置下发接口。

## 2. 工程与模块清单

[源码标签 2023.0.1.2](https://github.com/alibaba/spring-cloud-alibaba/tree/2023.0.1.2/spring-cloud-alibaba-examples/nacos-example) 对应提交 `6c26a49ec3f8991745a27783418529fe5b9db1f4`。本机工程位于 `D:\实习\sca-experiments\experiment-05\spring-cloud-alibaba`。

[Examples 父 POM](https://github.com/alibaba/spring-cloud-alibaba/blob/2023.0.1.2/spring-cloud-alibaba-examples/pom.xml) 分别聚合 Config、Discovery 和 Gateway。`nacos-example` 自身没有 POM。目录下有 2 个聚合 POM 和 9 个 JAR 应用模块。本轮覆盖全部 9 个应用，聚合 POM 只用于核对结构。

| 组 | 目录分支 | 应用模块 | 核对重点 |
|---|---|---|---|
| A | Config | `nacos-config-example` | Nacos Config Starter 与 Client |
| B | Discovery | `nacos-discovery-provider-example` | Nacos Discovery Starter 与 Client |
| C | Gateway | `nacos-gateway-provider-example` | 与 B 对照相同的直接依赖声明 |
| D | Gateway | `nacos-gateway-discovery-example` | 与 C 对照网关依赖 |
| E | Discovery | `nacos-discovery-consumer-example` | OpenFeign、LoadBalancer |
| F | Discovery | `nacos-discovery-consumer-sclb-example` | Alibaba Sentinel Starter |
| G | Discovery | `nacos-reactivediscovery-consumer-example` | WebFlux |
| H | Discovery | `nacos-discovery-spring-cloud-config-server-example` | Spring Cloud Config Server，排除 test 范围依赖 |
| I | Discovery | `nacos-discovery-spring-cloud-config-client-example` | 区分 Spring Cloud Config 与 Nacos Config |

## 3. 阿里技术栈适配测试

[根 POM](https://github.com/alibaba/spring-cloud-alibaba/blob/2023.0.1.2/pom.xml) 声明 Spring Boot 3.2.4、Spring Cloud 2023.0.1。[Alibaba BOM](https://github.com/alibaba/spring-cloud-alibaba/blob/2023.0.1.2/spring-cloud-alibaba-dependencies/pom.xml) 管理 Nacos Client 2.3.2。下表是扫描前的预判，执行时以 Maven 最终解析为准。应先解释与声明的差异，再固定基准。

| 核心组件 | 预计版本 | 预计引入关系 |
|---|---|---|
| `com.alibaba.cloud:spring-cloud-starter-alibaba-nacos-config` | 2023.0.1.2 | A 直接引入 |
| `com.alibaba.cloud:spring-cloud-starter-alibaba-nacos-discovery` | 2023.0.1.2 | B 至 I 直接引入 |
| `com.alibaba.nacos:nacos-client` | 2.3.2 | 经两个 Starter 分别传递引入，检查是否跨模块共享 |

**本轮基准**　筛选 `groupId` 为 `com.alibaba` 或以 `com.alibaba.` 开头的运行时 JAR。以 Maven 最终解析结果为准，覆盖 **24 个不同组件、71 条模块引入记录**。除上表三类核心组件外，单列 F 组的 Sentinel Starter 和各组的 Alibaba Commons。POM 预期与实际解析的差异见[执行记录](test-executions.md)第 0.3 节。

| 用例 | 验证方法 | 通过条件 |
|---|---|---|
| TC-FUNC-001 阿里组件识别完整性 | 从 A、B 分别追踪两种 Starter 到 Client 的路径，再逐模块以完整路径和 SHA-256 核对输入、单扫和合并报告 | 71 条引入记录在两种扫描中全部匹配，直接和传递依赖均无遗漏 |
| TC-FUNC-002 组件身份与版本 | 比较 Maven 坐标、JAR 内对应的 `pom.properties` 及两种报告的 Maven PURL | 24 个组件的 `groupId`、`artifactId`、`version` 逐条一致，三类核心组件均可核实 |

合并报告中的关联路径须与主记录、输入文件的散列一致，才能采用主记录的 PURL。缺少包标识时将身份标记为待核实。Nacos Client 的产品级 CPE 无法单独区分 Client 和 Server。若报告命中漏洞，另行核查公告适用范围。

## 4. 多模块项目扫描验证

**扫描要求**　保留 A–I 的独立输入目录，分别单扫，再合并扫描（ALL）。十次扫描应使用相同的 DC 版本、数据快照、分析器设置和抑制规则。以 Maven 清单核对文件覆盖及模块归属，以单扫报告核对合并结果。任一模块解析或导出失败时，全量验证记为阻塞。

| 步骤 | 用例 | 验证方法与通过条件 |
|---|---|---|
| 1 | TC-MOD-001 模块覆盖 | 9 个应用均有依赖树和非空输入。十次扫描退出码均为 0，均生成 HTML 和 JSON |
| 2 | TC-MOD-001 文件覆盖 | 复用 TC-FUNC-001 的扫描证据，核对全部 686 条输入路径和 145 个唯一 JAR，覆盖率均为 100%。额外记录须能追溯至来源 |
| 3 | TC-MOD-002 共享与独有依赖 | 比较 Maven、单扫和 ALL 的模块归属。9 × 145 个组合全部一致，共享文件保留各模块路径，独有文件无错归，HttpClient 两个版本可区分 |
| 4 | TC-MOD-003 漏洞扫描一致性 | 按模块、路径和散列还原 ALL，比较项目级 JAR 与 CVE 组合及逐模块漏洞记录。来源、编号、次数和完整内容均一致，零命中路径也须核对 |

**可选复核**　TC-FUNC-003 公告适用性核验和 TC-FUNC-004 已知样本回查不计入本轮六项用例。扫描结果一致不能证明漏洞实际适用。

### 4.1 TC-MOD-004 依赖子树与漏洞路径完整性

核对九个应用的全部 compile 和 runtime 依赖层级，保留零命中节点，排除测试和构建插件依赖。Maven 提供父子关系，DC 提供文件与漏洞记录，复核脚本生成子树和反查索引。

| 核对项 | 通过条件 |
|---|---|
| 树结构与文件 | 逐层核对根节点、坐标、深度、作用域、类型、分类器及父子关系。每个运行时 JAR 均可定位到输入、单扫及合并报告 |
| 节点统计 | 本节点与下级命中分别计数，子节点命中不计入父节点自身或同级节点 |
| 路径反查 | 两种扫描的每条漏洞关联均可反查至模块、版本及完整引入路径。核对 A、B 引入同一 Client 的不同路径 |
| 重复与冲突 | 对照 [Maven JSON 树](https://maven.apache.org/plugins/maven-dependency-plugin/examples/tree-mojo.html)和 [verbose 文本](https://maven.apache.org/plugins/maven-dependency-plugin/tree-mojo.html)，保留被省略的引用及冲突版本，指向实际选中节点，不重复计数 |

**原始树与补充关系**　原始 JSON 中的节点和父子关系须逐项一致。运行时清单中存在、原始树中缺失的依赖，须保留原树，以其他 Maven 输出逐条验证补充关系，注明来源及对上级统计的影响。证据不足的路径列为待核，不能计入通过数。DC 的 `relatedDependencies` 仅用于核对文件归属。

## 5. 归档与验收结论

**执行环境**　Windows 11、JDK 25.0.5.1、Maven 3.9.7、Dependency-Check CLI 13.1.0。2026-12-24 完成扫描，2026-12-25 使用 Python 3.12.14 离线复核。

| 验收项 | `run-01` 结果 | 结论 |
|---|---|---|
| 阿里技术栈适配 | 核心组件 3/3，全部阿里组件 24/24，71 条引入记录的文件、身份和版本均匹配 | 通过 |
| 多模块扫描 | 模块 9/9，输入路径 686/686，唯一 JAR 145/145，1,305 个归属组合和 4,332 条漏洞关联均一致 | 通过 |
| 子树与漏洞反查 | 9 棵树、695 个节点、686 条父子关系，未映射输入和待核路径均为 0。D 组可从 `CVE-2023-35116` 反查至 Jackson Databind | 通过 |

**本轮限制**

- A 组使用 D 盘原始数据库，B–I 和 ALL 使用 C 盘测试副本。十份报告的 NVD 时间戳和日志中的分析器配置一致，未核对数据库文件哈希，无法确认两份快照完全相同。漏洞一致性结论限于这十份报告。
- 686 条关系中，684 条来自原始树。H 组的 `spring-boot → spring-core → spring-jcl` 两条关系依据 verbose 运行时树、全作用域树和运行时清单重建。H 组原始树有 75 条关系，补充后为 77 条。相关上级统计取决于这条路径。

**归档位置**　`reports/Nacos/run-01/` 保存依赖树、输入清单、扫描报告、日志和复核结果。身份核验明细位于 `TC-FUNC-002/identity.csv`。子树复核脚本为 `multi-module/TC-MOD-004/verify-mod-004.py`，同目录保存 `subtrees.html` 和 `subtrees.json`。复核命令及证据见[测试执行记录](test-executions.md)。

<details>
<summary>附录　新批次的 Maven 导出、DC 扫描和文件覆盖初查（PowerShell）</summary>

在同一 PowerShell 会话依次执行。每轮创建新目录，保留已有批次。以下命令用于生成扫描输入和报告，复核已有的 `run-01` 无需重新扫描。

#### 导出九组依赖

按应用 POM 解析，保留完整父工程。Maven 的 [includeScope=runtime](https://maven.apache.org/plugins/maven-dependency-plugin/copy-dependencies-mojo.html) 覆盖 compile 和 runtime。按仓库目录结构导出，避免同名文件覆盖。

```powershell
$base = 'D:\实习\sca-experiments\experiment-05'
$repo = Join-Path $base 'spring-cloud-alibaba'
$src = Join-Path $repo 'spring-cloud-alibaba-examples\nacos-example'
$reportRoot = 'D:\实习\PRD-platform\reports\Nacos'
$i = 1
do {
    $run = Join-Path $reportRoot ('run-{0:D2}' -f $i)
    $i++
} while (Test-Path -LiteralPath $run)
$groups = [ordered]@{
    A = 'nacos-config-example'
    B = 'nacos-discovery-example\nacos-discovery-provider-example'
    C = 'nacos-gateway-example\nacos-gateway-provider-example'
    D = 'nacos-gateway-example\nacos-gateway-discovery-example'
    E = 'nacos-discovery-example\nacos-discovery-consumer-example'
    F = 'nacos-discovery-example\nacos-discovery-consumer-sclb-example'
    G = 'nacos-discovery-example\nacos-reactivediscovery-consumer-example'
    H = 'nacos-discovery-example\nacos-discovery-spring-cloud-config-server-example'
    I = 'nacos-discovery-example\nacos-discovery-spring-cloud-config-client-example'
}
$mvn = 'D:\DevelopmentTools\apache-maven-3.9.7\bin\mvn.cmd'
$plugin = 'org.apache.maven.plugins:maven-dependency-plugin:3.11.0'
$head = git -C $repo rev-parse HEAD
if ($head -ne '6c26a49ec3f8991745a27783418529fe5b9db1f4') { throw '请核对提交' }
New-Item -ItemType Directory -Path $run -ErrorAction Stop | Out-Null
$head | Set-Content "$run\commit.txt"
& $mvn -version | Tee-Object "$run\maven-version.txt"
$rows = foreach ($g in $groups.Keys) {
    $pom = Join-Path $src ($groups[$g] + '\pom.xml')
    $dir = Join-Path $run "input\$g"
    $groups[$g] | Set-Content "$run\$g-module.txt"
    $argsMaven = @('-f', $pom, '-Drevision=2023.0.1.2', '-B', '-ntp')
    & $mvn @argsMaven "$($plugin):tree" '-Dscope=runtime' "-DoutputFile=$run\$g-tree.txt" 2>&1 |
        Out-File "$run\$g-tree.log" -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$g 解析失败，请查看日志" }
    & $mvn @argsMaven "$($plugin):tree" '-Dscope=runtime' '-DoutputType=json' '-Dverbose=false' "-DoutputFile=$run\$g-tree.json" 2>&1 |
        Out-File "$run\$g-json.log" -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$g JSON 依赖树导出失败" }
    & $mvn @argsMaven "$($plugin):tree" '-Dscope=runtime' '-Dverbose=true' '-DoutputType=text' "-DoutputFile=$run\$g-verbose.txt" 2>&1 |
        Out-File "$run\$g-verbose.log" -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$g 详细依赖树导出失败" }
    & $mvn @argsMaven "$($plugin):copy-dependencies" '-DincludeScope=runtime' '-DincludeTypes=jar' '-Dmdep.useRepositoryLayout=true' "-DoutputDirectory=$dir" 2>&1 |
        Out-File "$run\$g-copy.log" -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "$g 导出失败，请查看日志" }
    $files = @(Get-ChildItem -LiteralPath $dir -Recurse -File -Filter '*.jar')
    if ($files.Count -eq 0) { throw "$g 输入为空" }
    foreach ($file in $files) {
        [pscustomobject]@{
            Group = $g
            Module = $groups[$g]
            Path = $file.FullName.Substring($dir.Length + 1)
            SHA256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        }
    }
}
$rows | Export-Csv "$run\input.csv" -NoTypeInformation -Encoding utf8
$rows | Group-Object Group | Select-Object Name,Count
Select-String -Path "$run\*-tree.txt" -Pattern 'com.alibaba.cloud:|com.alibaba.nacos:|spring-cloud-gateway-server:'
$run
```

#### 扫描九个模块和 ALL

核对 DC 版本、数据库目录和数据日期。若需更新，在首次扫描前统一完成。全批次固定同一数据目录并关闭自动更新。

```powershell
$dc = 'D:\实习\DependencyCheck-13.1.0\cli\target\release\bin\dependency-check.bat'
$data = 'D:\实习\dependency-check-data-13.1.0\TC-COMP-004-run-01'
if (-not (Test-Path -LiteralPath "$data\odc.mv.db")) { throw '请核对本地 NVD 数据目录' }
& $dc --version
foreach ($g in (@($groups.Keys) + 'ALL')) {
    $scan = if ($g -eq 'ALL') { "$run\input" } else { "$run\input\$g" }
    $out = Join-Path $run "dc\$g"
    New-Item -ItemType Directory -Path $out -ErrorAction Stop | Out-Null
    $opts = @('--project', "nacos-$g", '--scan', $scan, '--out', $out,
              '--format', 'JSON', '--format', 'HTML', '--data', $data,
              '--noupdate', '--disableOssIndex', '--disableCentral',
              '--disableVersionCheck', '--log', "$out\scan.log")
    & $dc @opts
    $code = $LASTEXITCODE
    $code | Set-Content "$out\exit-code.txt"
    if ($code -ne 0 -or
        !(Test-Path -LiteralPath "$out\dependency-check-report.json" -PathType Leaf) -or
        !(Test-Path -LiteralPath "$out\dependency-check-report.html" -PathType Leaf)) {
        throw "$g 扫描异常，请核对报告和日志"
    }
}
```

#### 初查文件覆盖

以下命令仅比较 SHA-256。额外散列可能来自 JAR 内嵌的 POM，须核实来源。路径归属、组件身份、漏洞内容及子树关系按第 3、4 节另行核对。

```powershell
function Get-NacosReportHashes([string]$ReportFile) {
    $report = Get-Content -LiteralPath $ReportFile -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($dep in $report.dependencies) {
        foreach ($entry in (@($dep) + @($dep.relatedDependencies))) {
            if ($entry.sha256) { $entry.sha256.ToUpperInvariant() }
        }
    }
}
$single = @{}
foreach ($g in $groups.Keys) {
    $single[$g] = @(Get-NacosReportHashes "$run\dc\$g\dependency-check-report.json" | Sort-Object -Unique)
}
$merged = @(Get-NacosReportHashes "$run\dc\ALL\dependency-check-report.json" | Sort-Object -Unique)
$check = foreach ($row in $rows) {
    [pscustomobject]@{
        Group = $row.Group
        Module = $row.Module
        Path = $row.Path
        SHA256 = $row.SHA256
        InSingle = $single[$row.Group] -contains $row.SHA256
        InMerged = $merged -contains $row.SHA256
    }
}
$check | Export-Csv "$run\coverage.csv" -NoTypeInformation -Encoding UTF8
$check | Where-Object { !$_.InSingle -or !$_.InMerged } | Format-Table Group,Path,InSingle,InMerged
$unique = @($rows.SHA256 | Sort-Object -Unique)
$missing = @($unique | Where-Object { $merged -notcontains $_ })
$extra = @($merged | Where-Object { $unique -notcontains $_ })
$union = @($single.Values | ForEach-Object { $_ } | Sort-Object -Unique)
[pscustomobject]@{
    Modules = @($rows.Group | Sort-Object -Unique).Count
    UniqueInput = $unique.Count
    Missing = $missing.Count
    Extra = $extra.Count
    CoveragePercent = [math]::Round(100 * ($unique.Count - $missing.Count) / $unique.Count, 2)
    SingleOnly = @($union | Where-Object { $merged -notcontains $_ }).Count
    MergedOnly = @($merged | Where-Object { $union -notcontains $_ }).Count
} | Tee-Object "$run\summary.txt"
```

</details>
