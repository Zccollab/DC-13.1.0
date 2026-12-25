# Dependency-Check 核心功能测试执行记录

## 1. TC-FUNC-001（依赖识别完整性）

### 1.1 期望结果（使用 Maven 建立依赖基准）

Spring PetClinic `d8fcd11` 的 Maven 依赖树中，`compile` 和 `runtime` 范围共包含 **88 个 JAR**（14 个直接依赖、74 个传递依赖）。这 88 个文件构成本次测试的基准。[Maven 依赖树](../../../reports/petclinic/run-01/dependency-tree.txt) · [运行时依赖清单 B.csv](../../../reports/petclinic/run-01/B.csv)

**通过条件**：扫描输入与基准清单一致；每个输入 JAR 都能在 Dependency-Check（DC）报告中按文件路径和 SHA-256 匹配，覆盖率达到 100%；报告中的额外记录均可说明来源。

在同一 PowerShell 会话中依次执行下列命令。先核对基准清单与扫描输入的文件名，并计算每个输入文件的 SHA-256，供下一步比对。

```powershell
$root = 'D:\实习'
$baseline = Import-Csv "$root\PRD-platform\reports\petclinic\run-01\B.csv"
$inputDir = "$root\petclinic-work\run-01\input-B"
$files = @(Get-ChildItem -LiteralPath $inputDir -Recurse -File -Filter *.jar)
$inputHashes = $files | Get-FileHash -Algorithm SHA256

$files.Count
Compare-Object $baseline.Name $files.Name
```

实测输入为 **88 个 JAR**，文件名与基准清单逐项一致（`Compare-Object` 无输出）。

![扫描输入目录的 JAR 计数为 88](../../../reports/petclinic/screenshots/Maven依赖解析.png)

### 1.2 实际结果

#### 1.2.1 报告记录分布

本次扫描使用 `run-01/input-B` 作为输入，原始 JSON 保存在 `petclinic-work/TC-FUNC-001-run-02`。报告包含 73 条顶层记录，其余关联记录位于 `relatedDependencies` 中。

| 报告中的位置 | 数量 | 核对结果 |
| --- | ---: | --- |
| 顶层 JAR 记录 | 71 | 对应 71 个输入 JAR |
| 关联 JAR 记录 | 17 | 对应其余 17 个输入 JAR |
| 顶层 `package.json` 记录 | 2 | 分别来自 `bootstrap-5.3.3.jar` 和 `font-awesome-4.7.0.jar` 内部，单列为额外记录 |

```powershell
$reportPath = "$root\petclinic-work\TC-FUNC-001-run-02\dependency-check-report.json"
$report = Get-Content -LiteralPath $reportPath -Raw -Encoding UTF8 | ConvertFrom-Json
$topJars = @($report.dependencies | Where-Object { $_.filePath -like '*.jar' })
$relatedJars = @($report.dependencies.relatedDependencies | Where-Object { $_.filePath -like '*.jar' })

$topJars.Count
$relatedJars.Count
$report.dependencies | Where-Object { $_.filePath -notlike '*.jar' } | Select-Object -ExpandProperty filePath
```

![DC 报告的顶层 JAR 与关联记录计数](../../../reports/petclinic/screenshots/顶层依赖和次层依赖.png)

#### 1.2.2 逐文件核对

合并两处 JAR 记录，按每个输入文件的完整路径查找报告记录。每个路径恰好命中一次，且基准清单、输入文件、DC 报告三方的 SHA-256 一致时，记为 `Match`。

```powershell
$jarRecords = $topJars + $relatedJars
$comparison = foreach ($inputHash in $inputHashes) {
    $name = Split-Path -Leaf $inputHash.Path
    $expected = $baseline | Where-Object { $_.Name -eq $name }
    $records = @($jarRecords | Where-Object { $_.filePath -eq $inputHash.Path })
    $matched = $records.Count -eq 1 -and $expected.SHA256 -eq $inputHash.Hash -and $records[0].sha256 -eq $inputHash.Hash
    [pscustomobject]@{
        Jar         = $name
        MavenSHA256 = $expected.SHA256
        InputSHA256 = $inputHash.Hash
        DCSHA256    = $records.sha256 -join ', '
        Status      = if ($matched) { 'Match' } else { 'Mismatch' }
    }
}
$comparison | Group-Object Status | Select-Object Count, Name
```

结果为 **88 条 `Match`**，路径缺失、重复匹配、哈希不一致均为 0。[查看 88 个 JAR 的 SHA-256 比对明细（CSV）](../../../reports/petclinic/dependency-comparison.csv)

### 1.3 总结

**通过。** 88 个输入 JAR 全部匹配，依赖识别覆盖率为 **88/88（100%）**。两条额外的 `package.json` 记录均已追溯到所属 JAR。

## 2. TC-FUNC-002（组件及版本准确性）

**执行结果：FAIL（CPE 产品映射存在反例）。** 2026-12-22 在 Windows 本机复测。关闭依赖归并后，88 个 JAR 均能找到与 Maven 一致的组件名和版本证据，40 个有 Maven PURL 的文件也全部匹配。但 DC 将 Spring Boot 的 Thymeleaf Starter 版本用于 Thymeleaf 引擎的 CPE，未满足产品与版本同时正确的要求。该记录没有关联漏洞，尚未据此确认漏洞误报或漏报。

### 2.1 期望结果与判定方法

沿用 TC-FUNC-001 的 [Maven 依赖树](../../../reports/petclinic/run-01/dependency-tree.txt) 和 [88 个 JAR 的基准清单](../../../reports/petclinic/run-01/B.csv)。在完整树中选取 `compile` 和 `runtime` 范围的 JAR，以完整路径定位文件，核对基准、扫描输入和报告中的 SHA-256。两个内嵌 `package.json` 不计入分母。

| 检查项 | 通过条件 |
| --- | --- |
| Maven PURL | 对每个已生成的标识，区分大小写核对 groupId、artifactId 和 version |
| 组件名称及版本证据 | 每个 JAR 的产品和版本证据中均能找到 Maven 对应值。记录证据来源，候选值命中不能单独证明最终映射正确 |
| CPE | 核对 Vendor、Product、Version 和 Update。先确认版本属于该产品，再判断版本是否一致。缺少独立 CPE 时单列调查 |
| 归并对照 | 原先缺少独立标识的 12 个关联 JAR 展开后均可核实名称、Manifest 版本及 CPE 版本 |

### 2.2 实际结果

#### 2.2.1 组件标识覆盖与 Maven PURL

开启归并的复测组复现了 TC-FUNC-001 的报告结构。顶层 JAR 从 `packages[].id` 读取 Maven PURL，关联 JAR 从 `relatedDependencies[].packageIds[].id` 读取。CPE 从 `vulnerabilityIds[].id` 提取。下表按文件计数，单个文件有多个 CPE 时仍只计一次。

| 报告中独立显示的标识 | JAR 数 | 核对结果 |
| --- | ---: | --- |
| PURL 与 CPE | 9 | 9 个 PURL 均匹配，另核对 14 条 CPE |
| 仅 PURL | 31 | 31 个 PURL 均匹配 |
| 仅 CPE | 10 | 核对 16 条 CPE |
| 均未显示 | 38 | 继续检查名称、版本证据和关联记录 |
| **合计** | **88** | **40 个有 PURL，19 个有 CPE，两者至少有一个的共 50 个** |

Maven PURL 覆盖率为 **40/88（45.45%）**，已输出的 PURL 坐标一致率为 **40/40（100%）**。

![PURL 核对结果，Both 组 9 个匹配，PURL Only 组 31 个匹配](../../../reports/petclinic/screenshots/purl组件识别对比.png)

#### 2.2.2 CPE 版本复核

19 个 JAR 对应 30 条 CPE。26 条版本字符串与 Maven 完全一致，另 4 条涉及 3 个文件。Hibernate Validator 对应两个厂商标识，所以分别保留。

![CPE 版本初筛，26 条完全一致，4 条须手动复核](../../../reports/petclinic/screenshots/cpe验证和需手工验证文件.png)

| 组件 | Maven 与 JAR 的 Implementation-Version | CPE 厂商 | Version / Update | 复核结论 |
| --- | --- | --- | --- | --- |
| hibernate-core | 6.5.2.Final | hibernate | `6.5.2 / *` | 数字版本相同，限定符未指定 |
| hibernate-validator | 8.0.1.Final | hibernate | `8.0.1 / *` | 数字版本相同，限定符未指定 |
| hibernate-validator | 8.0.1.Final | redhat | `8.0.1 / *` | 数字版本相同，限定符未指定 |
| thymeleaf | 3.1.2.RELEASE | thymeleaf | `3.1.2 / release` | 合并 Version 与 Update 后一致 |

对照 [Hibernate ORM 发布记录](https://hibernate.org/orm/releases/6.5/)、[Hibernate Validator 发布记录](https://hibernate.org/validator/releases/8.0/) 和 [Thymeleaf 发布记录](https://github.com/thymeleaf/thymeleaf/releases)，三个 JAR 的实际版本均与 Maven 一致。按 [CPE 2.3 命名规范](https://nvlpubs.nist.gov/nistpubs/Legacy/IR/nistir7695.pdf)，`*` 表示 ANY，不能等同于 `Final`。三条 Hibernate 记录保留限定符差异。

![三个 JAR 的四条 CPE 手动复核结果，含 Manifest 版本及 Update](../../../reports/petclinic/screenshots/文件需手动检验结果对比.png)

#### 2.2.3 无独立标识的 38 个文件

| 首轮分类 | 文件数 | 占 38 个文件的比例 | 处理结果 |
| --- | ---: | ---: | --- |
| EvidenceMatch | 26 | 68.42% | 顶层记录的产品名和版本证据均包含对应 Maven 值 |
| BundledReview | 12 | 31.58% | 首轮只显示关联记录，已通过下节的关闭归并测试复核 |

![38 个无独立标识的组件，26 个证据匹配，12 个需展开复核](../../../reports/petclinic/screenshots/38个neither文件详细情况.png)

### 2.3 Dependency Bundling 对照测试

**补充测试通过。** 两组均使用 PetClinic `d8fcd11`、DC CLI 13.1.0、JDK 25 和同一批 88 个 JAR。分别复制相同的本地数据库，禁用自动更新、Central、OSS Index 和 RetireJS，仅切换 `analyzer.dependencybundling.enabled`。两组退出码均为 0。NVD 最后检查时间为 2026-12-16 18:52（北京时间）。两组均提示内嵌 JavaScript 依赖缺少锁文件，JavaScript 检测完整性不在本项范围内。

| 指标 | 开启归并 | 关闭归并 |
| --- | ---: | ---: |
| 顶层 JAR / 关联 JAR | 71 / 17 | 88 / 0 |
| 独立显示匹配名称与版本证据的 JAR | 71 | 88 |
| PURL 与 CPE 均有 | 9 | 14 |
| 仅 PURL | 31 | 26 |
| 仅 CPE | 10 | 22 |
| 两种标识均未独立显示 | 38 | 26 |
| 有独立 CPE 的 JAR / CPE 条数 | 19 / 30 | 36 / 49 |
| CPE 版本完全一致 / 规范化一致 / 限定符未指定 | 26 / 1 / 3 | 44 / 2 / 3 |
| JAR 与漏洞编号组合数 | 102 | 163 |
| 全局唯一漏洞编号数 | 102 | 102 |

17 个原关联文件全部独立显示 CPE。5 个原本已有 PURL 的文件转为两种标识均有，12 个原本均无标识的文件转为仅有 CPE。其余 26 个文件仍未显示独立标识，归并无法解释这部分缺失。

<details>
<summary>原 12 个 BundledReview 文件的逐项复核结果</summary>

每行的 Maven 版本、JAR 内部 Implementation-Version 和 DC 的 Manifest 版本证据三者一致。下表的 CPE 取自关闭归并组各自的记录。

| artifactId | 原归入组件 | 核实版本 | CPE Version / Update |
| --- | --- | --- | --- |
| spring-aop | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-aspects | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-beans | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-context | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-context-support | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-expression | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-jcl | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-jdbc | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-orm | spring-tx | 6.1.8 | `6.1.8 / *` |
| spring-webmvc | spring-tx | 6.1.8 | `6.1.8 / *` |
| thymeleaf-spring6 | thymeleaf | 3.1.2.RELEASE | `3.1.2 / release` |
| tomcat-embed-websocket | tomcat-embed-core | 10.1.24 | `10.1.24 / *` |

</details>

展开后新增的 61 条关联分别来自 `tomcat-embed-websocket`（56）、`log4j-to-slf4j`（3）和 `thymeleaf-spring6`（2）。原 17 个关联文件展开后的 CPE 集合与漏洞编号集合均和各自的原上级记录一致。全局唯一编号的集合差为空，不能把 61 条新增关联算成新发现的漏洞。

### 2.4 产品映射异常与结论

**异常 TC-FUNC-002-01 · Starter 版本被用于 Thymeleaf 引擎。** 两组均可复现。DC 在 `spring-boot-starter-thymeleaf-3.3.0.jar` 下输出 `cpe:2.3:a:thymeleaf:thymeleaf:3.3.0:*:*:*:*:*:*:*`。字符串 `3.3.0` 与 Starter 的版本相同，但产品指向 Thymeleaf 引擎。

| 核实项 | 本机证据 |
| --- | --- |
| Maven 依赖关系 | `spring-boot-starter-thymeleaf:3.3.0` → `thymeleaf-spring6:3.1.2.RELEASE` → `thymeleaf:3.1.2.RELEASE` |
| Starter 构件 | [Spring Boot 文档](https://docs.spring.io/spring-boot/3.3/reference/using/build-systems.html)将其列为 Starter。本地 POM 声明依赖 thymeleaf-spring6 3.1.2.RELEASE，Starter JAR 中无 class 文件 |
| 引擎构件 | `thymeleaf-3.1.2.RELEASE.jar` 含 `org/thymeleaf/TemplateEngine.class`，其 CPE 为 `thymeleaf:thymeleaf:3.1.2:release` |
| 实际影响 | 两组的 Starter 记录均无漏洞编号。这里只确认映射不符合该构件身份，未据此判定误报或漏报 |

其他需保留的复核项包括 PostgreSQL JDBC 驱动同时关联数据库与驱动产品、LatencyUtils 对应通用的 `utils` 产品，以及 Jackson 模块间共享产品标识。产品级标识是否适用于具体模块，需结合公告范围核对。

**结论**　证据提取通过（88/88），已有 Maven PURL 的坐标核对通过（40/40），归并补测通过（12/12）。产品映射出现可复核反例，按测试计划将 TC-FUNC-002 整体记为 **FAIL**。上述三个比例均不可用作全部组件最终身份及版本的准确率。TC-FUNC-003 逐条核对已报告漏洞的适用范围，TC-FUNC-004 仍以 88 个 JAR 为全集，包含无独立标识的 26 个文件。

<details>
<summary>复现命令与测试输入（PowerShell）</summary>

在新的临时目录中执行，原输入及数据库保持不变。分别检查 on 与 off 下的 dependency-check-report.json。按文件路径与哈希定位后，核对 productEvidence 和 versionEvidence 的 value 字段。四张截图记录开启归并组的初筛及复核结果。

```powershell
$root = 'D:\实习'
$dc = "$root\DependencyCheck-13.1.0\cli\target\release\bin\dependency-check.bat"
$inputDir = "$root\petclinic-work\run-01\input-B"
$db = "$root\dependency-check-data-13.1.0\TC-COMP-004-run-01"
$run = Join-Path $env:TEMP ("dc-bundling-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $run | Out-Null
foreach ($mode in 'off', 'on') {
    $out = Join-Path $run $mode
    New-Item -ItemType Directory -Path $out | Out-Null
    Copy-Item -LiteralPath $db -Destination "$out\data" -Recurse
    $enabled = ($mode -eq 'on').ToString().ToLowerInvariant()
    "analyzer.dependencybundling.enabled=$enabled" |
        Set-Content "$out\bundling.properties" -Encoding ascii
    & $dc --project PetClinic-d8fcd11 --scan $inputDir --data "$out\data" `
        --noupdate --disableOssIndex --disableCentral --disableRetireJs `
        --propertyfile "$out\bundling.properties" --format JSON --format HTML `
        --out $out --log "$out\scan.log"
    if ($LASTEXITCODE -ne 0) { throw "Scan failed: $mode" }
}
$run
```

</details>

## 3. TC-FUNC-003（已报告漏洞的适用性）

### 3.1 期望结果

逐条核对 DC 报出的 JAR 与 CVE。根据测试计划，已判定项精确率须达 100%，确认误报为 0，证据不足项单列。

### 3.2 实际结果

**FAIL（制品级初核）**。2026-12-22 复核 Spring PetClinic `d8fcd11` 的 DC 13.1.0 报告。102 条记录都能找到维护方公告，但其中 16 条指向本次 88 个 JAR 未包含的模块或发行物。仅 Log4j 的两个明确反例就已使本用例未达标。

| DC 主报告文件 | 报告数 | 组件与版本相符 TP | 本批不适用 FP | 待核实 |
| --- | ---: | ---: | ---: | ---: |
| `jackson-databind-2.17.1.jar` | 4 | 4 | 0 | 0 |
| `log4j-api-2.23.1.jar` | 3 | 1 | 2 | 0 |
| `postgresql-42.7.3.jar` | 1 | 1 | 0 | 0 |
| `spring-core-6.1.8.jar` | 35 | 1 | 6 | 28 |
| `spring-data-jpa-3.3.0.jar` | 1 | 1 | 0 | 0 |
| `thymeleaf-3.1.2.RELEASE.jar` | 2 | 2 | 0 | 0 |
| `tomcat-embed-core-10.1.24.jar` | 56 | 45 | 8 | 3 |
| **合计** | **102** | **55** | **16** | **31** |

- **公告可追溯率**为 102/102（100%）。所列版本数字均落入对应公告的相关分支区间。仅凭数字无法判定模块。
- **已判定比例**为 71/102（69.61%）。已判定项的制品级精确率为 55/(55+16) = **77.46%**。31 条待核实记录暂不计入分母。
- **运行影响待查**。TP 表示公告涉及的产品、版本和功能线索与报告 JAR 相符。类文件用于定位功能，不能证明应用实际执行了相关方法。未进行运行时触发验证，不能把 55 解读为可利用漏洞数。

![DC 按 JAR 统计的报告数，7 个主 JAR 中 Tomcat 有 56 条](../../../reports/petclinic/screenshots/DC检测漏洞组件.png)

![102 条报告记录的严重性分布：严重 26、高危 39、中危 32、低危 5](../../../reports/petclinic/screenshots/DC漏洞分布情况及级别.png)

### 3.3 复核方法

1. 从 TC-FUNC-001 的 run-02 JSON 提取 `dependencies[].fileName`、SHA-256、CPE、关联文件及 `vulnerabilities[]`。用 Maven 依赖树和 B.csv 校验全部 88 个输入文件的身份和哈希。按主 JAR 与 CVE 配对得到 102 条，涉及 7 个主 JAR、102 个唯一 CVE。
2. 打开明细中的维护方公告，按 CVE 核对产品、模块、版本上下界和使用条件。区间 `[a,b)` 包含 a、排除 b，`a to b` 包含两端。区间仅列本次相关的发布分支。38 条补有 GHSA 别名和链接，空白表示未补齐。尚未独立逐条确认所有编号的最新撤回状态。
3. 将公告要求的模块与 88 个 JAR 及其内部类清单对照。目标模块明确缺失时记为 FP。若相关代码可能在其他 JAR 或共享模块中，先列为 Pending。FP 仅针对这批扫描输入，外部容器与其他部署物另核。
4. 对照 TC-FUNC-002 的归并开关结果。开启时报告项和评分与本次基准一致。关闭时得到 163 个 JAR 与 CVE 的组合，唯一 CVE 仍为 102 个。统计采用原报告，避免把两组相加。
5. 对照本地 NVD 数据库快照，报告中 102 个 CVSS 3.1 基础分和 3 个附加 CVSS 4.0 基础分均与同版本记录一致。快照最后检查于 2026-12-16 18:52:41（北京时间）。这项检查只验证报告与快照的一致性，不能证明当前在线评分或漏洞适用性。

### 3.4 典型样本（Sample）

#### 3.4.1 Log4j API 的三条报告记录

**同一条 CPE 下的三个结果。** DC 为 `log4j-api-2.23.1.jar` 列出 `cpe:2.3:a:apache:log4j:2.23.1:*:*:*:*:*:*:*`，置信度为 HIGHEST。这里的产品名只有 `log4j`。实测清单里只有 `log4j-api` 和 `log4j-to-slf4j` 两个 Log4j 构件。

| 维护方公告 | 公告涉及的模块 | 相关版本区间 | 本批证据及初判 |
| --- | --- | --- | --- |
| [CVE-2026-49844](https://logging.apache.org/security.html#CVE-2026-49844) | `log4j-api` | `[2.13.1,2.25.5)` | **TP**。2.23.1 在区间内，包内存在 `MapMessage.class`。项目是否使用有关 JSON 序列化路径待查。 |
| [CVE-2026-34477](https://logging.apache.org/security.html#CVE-2026-34477) | `log4j-core` | `[2.12.0,2.25.4)` | **FP**。清单中没有 Core，API 包版本相同也无法满足模块条件。 |
| [CVE-2026-34479](https://logging.apache.org/security.html#CVE-2026-34479) | `log4j-1.2-api` | `[2.7,2.25.4)` | **FP**。本批没有公告指定的 1.2 兼容桥。`log4j-to-slf4j` 功能不同。 |

**误报样本 CVE-2026-34477**

DC 将这条记录归到 `log4j-api-2.23.1.jar`。

![DC 在 Log4j API 下列出三条 CVE，并展开 CVE-2026-34477 的记录](../../../reports/petclinic/screenshots/误检sample样例图1.png)

NVD 页面中的 CPE 使用通用产品名 `log4j`，同页的受影响产品表列出 Apache Log4j Core。

![NVD 列出的通用 Log4j CPE 和 Apache 提供的 Log4j Core 产品范围](../../../reports/petclinic/screenshots/误检sample样例官方图.png)

Apache 公告将受影响组件列为 Log4j Core。本批 Maven 清单中没有 `log4j-core`，因此该条在本批输入中判为 FP。

![Apache 公告中 CVE-2026-34477 的受影响组件及版本范围](../../../reports/petclinic/screenshots/apache影响情况信息.png)

#### 3.4.2 Spring DataBinder 的组件归属

[CVE-2024-38820](https://spring.io/security/cve-2024-38820) 在报告中挂在 `spring-core-6.1.8.jar`。该版本位于 6.1.0 至 6.1.13 区间，`DataBinder.class` 在同批的 `spring-context-6.1.8.jar` 中。该条保留为 **Pending**，需进一步核对组件归属和项目的数据绑定配置。

#### 3.4.3 Tomcat 安装器的适用范围

[CVE-2025-49124](https://tomcat.apache.org/security-10.html) 的 [GitHub 公告](https://github.com/advisories/GHSA-42wg-hm62-jcwg) 列出嵌入式核心包。Apache 将场景限定在 Windows 安装器，本次扫描仅含 JAR，按维护方说明初判为 FP。

### 3.5 证据与后续核实

- [102 条核验明细](vulnerability-verification.csv) · [结构化结果](vulnerability-verification.json) · [原报告字段摘录](report-extract.json) · [本地评分快照](nvd-scores.tsv)
- [16 条不适用记录](false-positives.csv) 涉及 Log4j 2 条、Spring 6 条、Tomcat 8 条。逐条保留公告链接及缺少的模块或发行物。
- [31 条待核实记录](pending.csv) 中，28 条 Spring 记录的相关类位于其他模块，2 条 Tomcat 记录对应关联的 WebSocket 包，1 条仍需确认日志实现和运行环境。优先核对 Spring MVC 的 12 条，再核对共享模块与部署条件。
- 原报告 `TC-FUNC-001-run-02/dependency-check-report.json` 的 SHA-256 为 `058f6e9f04a54e3a4be4ec3599eaf46e4f248b35586314247ce3c2dce270d306`。截图分别见本节的实际结果和 Log4j 样本。

### 3.6 总结

本次可确认全部编号均有公告依据，且存在明确的模块误配。后续按公告的适用条件补核运行环境与配置，保留无法判断的记录。TC-FUNC-004 另从独立基准检查漏报。

### 3.7 PowerShell 复查示例

以下命令只读取已有报告和清单。先看 DC 把哪三条 CVE 归到 Log4j API，再看实际安装包中有哪些 Log4j 模块。打开上表的 Apache 链接，逐条核对公告中的 Components affected 与 Versions affected。

```powershell
$reportPath = 'D:\实习\petclinic-work\TC-FUNC-001-run-02\dependency-check-report.json'
$listPath = 'D:\实习\PRD-platform\reports\petclinic\run-01\B.csv'
$dc = Get-Content -LiteralPath $reportPath -Raw -Encoding UTF8 | ConvertFrom-Json
$rows = foreach ($dep in $dc.dependencies) {
    foreach ($v in $dep.vulnerabilities) {
        if ($null -ne $v.name) {
            [PSCustomObject]@{
                JAR = $dep.fileName
                CVE = $v.name
                Source = $v.source
                Severity = $v.severity
            }
        }
    }
}
$rows | Group-Object JAR | Select-Object Count, Name
$rows | Where-Object JAR -eq 'log4j-api-2.23.1.jar' | Format-Table -AutoSize
Import-Csv -LiteralPath $listPath | Where-Object Name -like 'log4j-*.jar' |
    Select-Object -ExpandProperty Name
```

预期为 7 组、102 条记录，Log4j API 对应 3 条，清单列出 2 个 Log4j 文件。若报告哈希不同，应将新报告作为另一轮测试。


## 4. TC-FUNC-004（已知漏洞漏报）

### 4.1 期望结果

### 4.2 实际结果

### 4.3 截图路径

### 4.4 总结
