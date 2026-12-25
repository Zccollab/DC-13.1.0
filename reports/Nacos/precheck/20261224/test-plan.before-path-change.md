# Spring Cloud Alibaba Nacos Example 测试计划

**目标**　阿里技术栈适配测试和多模块项目扫描验证  
**工具**　OWASP Dependency-Check 13.1.0　　**计划编号**　TP-NACOS-01　　**版本**　1.2  
**日期**　2026-12-24　　**状态**　已核对模块及依赖声明，待执行

## 1. 验收范围

| 验收目标 | 要回答的问题 | 主要证据 |
|---|---|---|
| 阿里技术栈适配 | DC 能否识别 Nacos Config、Discovery 两种 Starter 及它们引入的 Nacos Client，并准确报告组件与版本？ | Maven 依赖树、JAR 元数据、DC JSON 中的文件散列和包标识 |
| 多模块项目扫描 | 同时扫描 9 个应用模块的运行时依赖时，共享和独有的 JAR 是否都能被识别？合并后是否出现无法解释的结果差异？ | 模块清单、输入文件清单、9 份单扫报告和 1 份合并报告 |

**多模块验收还要回答**　从任何一个模块或依赖节点展开，能否看到整棵已解析的运行时依赖子树、各节点的扫描结果，并从漏洞反查引入路径？

这里的适配指静态依赖分析。Maven 负责解析多模块工程中的运行时依赖，DC CLI 调用 Core 扫描导出的 JAR。结果只覆盖这一流程，不能据此声称 DC 能直接从源码自动解析所有 Maven 子模块。无需启动 Nacos Server 或调用注册发现、配置下发接口。

## 2. 工程与模块清单

[源码标签 2023.0.1.2](https://github.com/alibaba/spring-cloud-alibaba/tree/2023.0.1.2/spring-cloud-alibaba-examples/nacos-example) 对应提交 `6c26a49ec3f8991745a27783418529fe5b9db1f4`。本机工程位于 `D:\实习\sca-experiments\experiment-05\spring-cloud-alibaba`。原始的 `reports/project-version.txt` 和 `reports/module-inventory.csv` 是全仓库记录，保留原件，在新运行目录单独记录本轮范围。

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

### TC-FUNC-001　阿里组件识别完整性

| 步骤 | 操作 | 预期结果 |
|---|---|---|
| 1 | 从 A、B 的依赖树分别追踪 Config 和 Discovery 到 Client 的路径，再核对其余模块 | 记录每个模块实际引入的核心组件、版本及直接或传递关系 |
| 2 | 按模块核对 Maven 清单与导出 JAR，计算 SHA-256 | 每个应扫描的核心组件均有输入文件。导出失败单独记录为前置阻塞 |
| 3 | 将输入散列与各单扫和合并 JSON 的主文件及关联文件比较 | 核心组件的文件覆盖率为 100%，无无法解释的遗漏 |

### TC-FUNC-002　组件身份与版本准确性

| 步骤 | 操作 | 预期结果 |
|---|---|---|
| 1 | 比较 Maven 最终坐标、JAR 内的 pom.properties 和 DC 报告中的 Maven PURL 或其他明确包标识 | 三类核心组件的 groupId、artifactId、version 均可核实且一致。仅文件名相同不能判为通过 |
| 2 | 检查 Nacos Client 的产品标识与报告漏洞，若有命中则复核公告适用的组件和版本 | 区分 Client 与 Server。仅存在产品级 CPE 时记录粒度限制，不直接判误报 |
| 3 | 补查 F 的 `spring-cloud-starter-alibaba-sentinel` 及实际引入的 Alibaba 公共组件 | 独立记录补充样本及版本，不以补充样本替代三个核心组件 |

**通过条件**　核心样本齐全、身份和版本均可核实且正确。若散列已找到但缺少报告中的包标识，记录“已发现文件，组件身份待核实”。未检出 CVE 也可以通过组件识别测试。

## 4. 多模块项目扫描验证

先保留各模块的原始目录，再做 9 次单独扫描与 1 次合并扫描。单扫作为一致性对照，Maven 清单作为独立的完整性基准。所有组使用相同 DC 版本、数据快照、分析器设置和抑制规则。

| 步骤 | 操作 | 预期结果 |
|---|---|---|
| 1　模块覆盖 | 按父 POM 核对 Config 1 个、Discovery 6 个、Gateway 2 个应用。逐模块导出 compile 和 runtime 范围 JAR | 9/9 个模块均有依赖树、非空输入和成功的单扫报告，合并扫描成功生成 HTML 与 JSON |
| 2　唯一文件覆盖 | 将 ALL 与九组原始输入的 SHA-256 并集对照，再与九份单扫的并集对照 | 每个输入的唯一散列均可在 ALL 中找到，覆盖率 100%。额外项按来源核查 |
| 3　共享与独有依赖 | 选取实际由多个模块使用的 Client 和仅一个模块使用的 JAR，例如先检查 D 的 Gateway Server、F 的 Sentinel Starter | 共享 JAR 即使合并展示也能查到，独有 JAR 不丢失。保留模块与文件的对应关系 |
| 4　结果一致性 | 分别对比组件坐标集合和“坐标（含版本）+ CVE”集合，列出仅单扫或仅合并出现的项 | 无无法解释的差异。若两边均无 CVE，只说明在该快照下均未命中，不能证明漏洞检出能力 |

**判定与限制**　模块覆盖和唯一文件覆盖均达标、关键组件与单扫结果一致后才判通过。任一模块解析失败时，报告已完成的范围并将全量验证记为阻塞。路径覆盖和内容覆盖分别统计，借助 Maven 清单还原出的模块归属不能记作 DC 原生解析能力。对合并报告的关联文件，不直接继承主文件的漏洞。

**可选复核**　沿用 TC-FUNC-003、004 对报告的漏洞做公告核验和已知样本回查。若要复核 Tomcat 或 Gateway，先确认实际坐标和版本。这两项不替代上述两个验收目标。

### 4.1 专项用例　依赖子树与漏洞路径完整性

**范围约定**　按两层结构交付。第一层是 Nacos Example 下 Config、Discovery、Gateway 的全部 9 个应用。第二层是各应用在 Maven 最终解析的 compile 和 runtime 范围中的全部层级。保留没有命中漏洞的节点。测试、构建插件等依赖不纳入本轮运行时 JAR 扫描。

| 步骤 | 操作 | 预期结果 |
|---|---|---|
| 1　逐层核对 | 逐模块从 Maven JSON 根节点开始，递归核对每个父子关系、深度、坐标、scope、type 和 classifier | 9 棵树都有根节点。每棵树节点数与父子关系均和原始 JSON 一致，不能只保留有 CVE 的分支 |
| 2　关联文件 | 用模块、坐标、类型和分类器定位仓库布局中的 JAR，再用输入 SHA-256 关联单扫与合并报告 | 每个范围内 JAR 节点均有匹配结果。找不到输入、无 DC 记录、仅作关联文件出现的情况分别标记，不能当作零漏洞 |
| 3　核对本节点和下级 | 在单扫报告中选一条真实命中，核对来源、编号和严重度。展开其父节点及同级分支 | 命中出现在相应文件节点。父节点的下级统计包含该项，但父节点自身和无关兄弟节点不因此被判为命中 |
| 4　反向追溯 | 从漏洞编号查到组件、版本、应用及完整路径。再选共享的 Nacos Client，检查 A 和 B 的来源 | 各受影响模块均能查到对应路径。保留重复出现的位置，汇总时按坐标、散列、来源与漏洞编号去重 |
| 5　交叉检查 | 将 JSON 树、verbose 文本、输入清单和 DC 原始 JSON 对读，复核待核节点和未映射输入 | 未选中的冲突版本不得冒充实际扫描组件。若 Maven 省略了重复引用，将其记录在补充证据中 |

**预期路径示例**　A 模块经 Nacos Config Starter 引入 Nacos Client，B 模块经 Nacos Discovery Starter 引入 Nacos Client。以实际依赖树为准。若某个 Client 的下级 JAR 命中漏洞，需继续展开到这个 JAR，并注明命中来源。

**判定**　有效树节点和父子关系完整率均为 100%，范围内 JAR 均有明确状态，未匹配记录及单扫、合并差异均已核实。无真实命中时，漏洞反向追溯标记为“本样本未覆盖”。单扫或合并报告出现额外嵌套文件，需单独记录其容器路径与依据，不强行挂到 Maven 节点。

**边界**　[Maven JSON 树](https://maven.apache.org/plugins/maven-dependency-plugin/examples/tree-mojo.html) 展示解析后保留的路径。[verbose 文本](https://maven.apache.org/plugins/maven-dependency-plugin/tree-mojo.html) 补充被省略的节点。若需在树中展开同一模块内每一条重复引用路径，另行核对 verbose 输出或构建依赖图，本工具不把选中树等同于全部可能的引用路径。DC 的 relatedDependencies 表示关联文件，不能直接用作 Maven 父子关系。

## 5. PowerShell 操作与证据

### 5.1 在 PowerShell 中导出九组依赖

下列命令使用本机目录，每次建立新的运行目录。通过每个应用的 POM 单独解析，保留父 POM 所在的完整仓库。Maven 的 [includeScope=runtime](https://maven.apache.org/plugins/maven-dependency-plugin/copy-dependencies-mojo.html) 包含 compile 与 runtime 范围。使用仓库目录结构避免同名文件覆盖。

```powershell
$base = 'D:\实习\sca-experiments\experiment-05'
$repo = Join-Path $base 'spring-cloud-alibaba'
$src = Join-Path $repo 'spring-cloud-alibaba-examples\nacos-example'
$run = Join-Path $base ('reports\nacos-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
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

先核对九份依赖树及输入清单，记录三个核心组件的坐标、引入路径、模块和 SHA-256。若 Maven 解析或导出失败，查看对应日志，排除仓库访问、父 POM、BOM 或路径长度问题后再用新目录重跑。

### 5.2 复用同一 PowerShell 会话，确认数据快照后执行扫描

示例指向已有本地数据库，执行前核对数据日期与 DC 版本。若需要更新，在首轮之前统一完成。每个单组只扫描对应输入目录，合并组只扫描九组输入的共同父目录。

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
    if ($code -ne 0 -or !(Test-Path "$out\dependency-check-report.json")) {
        throw "$g 扫描异常，请核对报告和日志"
    }
}
```

### 5.3 核对文件覆盖率

同一会话中执行。此段只比较文件内容，不能自动判断 PURL、CVE 或模块路径是否正确。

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

### 5.4 生成可展开的子树报告

准备 Python 3.9 或更高版本，脚本只使用标准库。在完成第 5.1 至 5.3 节的同一 PowerShell 会话中执行。若脚本下载到了别处，请将路径改为实际保存位置。

```powershell
$helper = 'C:\Users\zhenm\Documents\ChatGPT\实习\nacos_subtree_report.py'
python $helper $run
if ($LASTEXITCODE -ne 0) { throw '子树报告生成失败，请检查各组输入和扫描结果' }
Invoke-Item -LiteralPath "$run\subtrees.html"
```

- `subtrees.html` 支持逐层展开，展示本节点单扫和合并结果、引入路径、下级节点数、下级单扫命中数与待核数。
- `subtrees.json` 中的 `modules` 保留解析树。`findingsByPath` 可按漏洞编号反查路径，`mode` 区分单扫和合并，不能将两组相加。`unmappedInputs` 列出未与树节点对应的输入文件。
- `single` 和 `merged` 包含包标识、CPE、命中和抑制信息。`refs` 为对应原始报告 `dependencies` 数组的零起始索引，可查阅说明、评分和参考链接。若报告有分析器异常、同一包存在多个候选标识或仅有合并关联项，人工核对后再作结论。
- 脚本按 Maven 仓库布局和文件散列汇总。它不启动扫描，也不判断 CVE 是否实际适用。核对未映射输入、额外文件及差异时同时保留原始报告。

### 5.5 归档与结论

保留模块清单、九份依赖树、`input.csv`、十组扫描的 HTML、JSON、退出码和日志，以及 `coverage.csv` 与 `summary.txt`。另附三类核心组件的 Maven 坐标与报告标识对照，以及单扫和合并的差异明细。截图优先选取两条 Starter 引入 Client 的路径、DC 组件标识和合并覆盖统计。

| 验收项 | 执行后填写 |
|---|---|
| 阿里技术栈适配 | 三类核心组件中，文件已识别 ___/3，身份与版本正确 ___/3。缺失或误识别项 ___。结论 ___ |
| 多模块项目扫描 | 完成模块 ___/9，合并输入唯一 JAR ___ 个，匹配 ___ 个，未解释差异 ___ 项。结论 ___ |
| 子树完整性 | 有效树 ___/9，漏失节点 ___，漏失父子关系 ___，未映射输入 ___，待核节点 ___，真实漏洞反查样本 ___。结论 ___ |

一并归档九组 JSON 树及 verbose 文本、子树 HTML 和 JSON、共享组件的两条引入路径截图、真实漏洞反查记录以及未解决差异清单。
