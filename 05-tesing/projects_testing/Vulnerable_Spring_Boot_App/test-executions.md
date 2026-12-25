# Vulnerable Spring Boot App 测试执行记录

**批次**　`run-01`　·　**执行日期**　2026-12-25　·　**工具**　OWASP Dependency-Check（DC）CLI 13.1.0　·　[测试计划](test-plan.md)

## 1. TC-FUNC-001　输入覆盖核对

**通过（44/44，100%）。** Gradle 清单中的 44 个运行时 JAR 均能在扫描目录和 DC 报告中唯一定位，三方 SHA-256 全部一致。DC 将 18 个文件归入 6 条顶层记录，展开后共 **26 条顶层记录 + 18 条关联记录 = 44 条文件记录**。

### 1.1 确认 Gradle 基准

核对 `damn-vulnerable-spring-boot-app` 的 Git 提交，当前 `HEAD` 与[版本记录](../../../reports/vulnerable/reports/project-version.txt)均为 `c95c4f5c3ff9304356b7a53f83f0eaa973e76a87`。以 `runtimeClasspath` 为准，[依赖收集日志](../../../reports/vulnerable/reports/dependency-collection.log)显示构建成功，[依赖树](../../../reports/vulnerable/reports/dependency-tree.txt)中未发现 `FAILED` 或 `UNRESOLVED`。

[Gradle 文件清单](../../../reports/vulnerable/reports/dependency-files.csv)包含 7 个直接依赖和 37 个纯传递依赖。扫描目录 `build/all-dependencies/` 中有 44 个 JAR，文件名和 SHA-256 分别去重后均为 44 个。

<details>
<summary>图 1–2　核对工程提交、依赖解析结果和文件数量</summary>

![图 1　Git 提交与版本记录一致，Gradle 构建成功，未解析依赖数为 0](../../../reports/vulnerable/screenshots/Gradle基础依赖扫描.png)

![图 2　7 个直接依赖加 37 个纯传递依赖，实际文件、不同文件名及不同 SHA-256 均为 44 个](../../../reports/vulnerable/screenshots/Gradle依赖数量统计.png)

</details>

### 1.2 核对实际扫描输入

按文件名将清单与[实际输入文件](../../../reports/vulnerable/run-01/TC-FUNC-001/actual-input-files.csv)双向匹配，重新计算每个 JAR 的 SHA-256。结果为 **44 个匹配，缺失、重复、额外文件和哈希差异均为 0**。图 3 中的 `commons-collections-3.2.jar` 在第 1.5 节继续与 DC 报告核对。

[Gradle 与输入逐项对照](../../../reports/vulnerable/run-01/TC-FUNC-001/gradle-input-comparison.csv) · [扫描前核对汇总](../../../reports/vulnerable/run-01/TC-FUNC-001/input-verification-summary.csv)

<details>
<summary>图 3　44 个输入文件的比对结果及 Commons Collections 样本</summary>

![图 3　ExpectedFiles、ActualFiles 和 Match 均为 44，样本的预期散列与实际散列相同](../../../reports/vulnerable/screenshots/44个文件一致性以及样本哈希对照.png)

图中黄色提示来自 PowerShell 导出 CSV 时使用的 `-NoTypeInformation` 参数。汇总文件已生成，内容与终端统计一致。

</details>

### 1.3 执行 DC 独立扫描

使用独立 CLI 扫描上述 JAR 目录，复用本地数据库，关闭自动更新、OSS Index、Central 和 RetireJS。以本批次 [JSON 报告](../../../reports/vulnerable/run-01/main/dependency-check-report.json)中的 `scanInfo.engineVersion` 确认引擎版本为 `13.1.0`。

| 核对项 | 实际结果 | 证据 |
|---|---|---|
| 扫描范围 | 仅扫描 `build/all-dependencies/` 下的 44 个 JAR | [扫描参数](../../../reports/vulnerable/run-01/main/scan-arguments.txt) |
| 起止时间 | 北京时间 14:57:42–14:57:54，命令总耗时约 12.03 秒 | 图 4 的 `StartTime`、`EndTime` 和 `Duration` |
| 分析阶段 | DC 记录 `Analysis Complete (8 seconds)`，未发现 `ERROR` 或 `Analysis Exception` | [扫描日志](../../../reports/vulnerable/run-01/main/scan.log) |
| 扫描输出 | [退出码](../../../reports/vulnerable/run-01/main/exit-code.txt)为 `0`，[HTML](../../../reports/vulnerable/run-01/main/dependency-check-report.html) 和 JSON 均已生成，JSON 顶层有 26 条记录 | 图 4 的 `ExitCode` 和 `TopLevelDependencies` |

![图 4　DC 13.1.0 扫描 44 个 JAR，退出码为 0，报告顶层有 26 条记录](../../../reports/vulnerable/screenshots/DC扫描结果.png)

图 4 中的 `ReportDate` 取自 JSON 的 `2026-12-25T06:57:53.980417Z`，对应北京时间 14:57:53.980，处于本次扫描时段内。

### 1.4 解释 44 个输入与 26 条顶层记录的差异

从 `dependencies` 开始递归展开 `relatedDependencies`，保留每个关联文件所属的顶层文件。对照[归并汇总](../../../reports/vulnerable/run-01/TC-FUNC-001/bundling-summary.csv)，6 个归并组共包含 18 条关联记录。展开后得到 44 个不同的 SHA-256，没有缺失值。

![图 5　26 条顶层记录与 18 条关联记录合计 44 条，唯一 SHA-256 为 44 个](../../../reports/vulnerable/screenshots/dependency%20bundling信息.png)

| Gradle 引入方式 | 基准 JAR | DC 顶层记录 | DC 关联记录 | 三方哈希一致 |
|---|---:|---:|---:|---:|
| 直接依赖 | 7 | 4 | 3 | 7/7 |
| 纯传递依赖 | 37 | 22 | 15 | 37/37 |
| **合计** | **44** | **26** | **18** | **44/44** |

[展开明细](../../../reports/vulnerable/run-01/TC-FUNC-001/dc-expanded-dependencies.csv)显示，`spring-boot` 和 `spring-tx` 各归并 7 个文件，`groovy-xml`、`logback-core`、`tomcat-embed-core` 和 `tomcat-juli` 各归并 1 个。图 6 的 `Parent` 表示 DC 将文件展示在哪条记录下，不能据此推断 Gradle 的依赖层级。

例如，Gradle 直接引入的 `spring-boot-starter-groovy-templates`、`spring-boot-starter-jdbc` 和 `spring-boot-starter-web` 都列在 `spring-boot-1.5.13.RELEASE.jar` 下。只查顶层会漏计这 3 个直接依赖和 15 个纯传递依赖。

![图 6　18 个关联文件及其所属的 6 个 DC 顶层文件](../../../reports/vulnerable/screenshots/关联依赖展开.png)

### 1.5 验证三方 SHA-256

以唯一文件名匹配 Gradle 清单、实际输入和展开后的报告，复核输入与报告的完整路径，再统一十六进制字母大小写比较 SHA-256。反向核对报告中的每条记录，确认均有对应输入。[三方对照明细](../../../reports/vulnerable/run-01/TC-FUNC-001/three-way-hash-comparison.csv)中 44 条状态均为 `Match`。

图 7 展示两种记录的查找方式。下标从 0 开始，表中仅显示散列的前 12 位，实际比较使用全部 64 位。

| 样本 | Gradle 类型 | JSON 位置 | 三方一致的 SHA-256 前缀 |
|---|---|---|---|
| `commons-collections-3.2.jar` | 直接依赖 | `dependencies[1]` | `093FEA360752` |
| `tomcat-embed-websocket-8.5.31.jar` | 纯传递依赖 | `dependencies[22].relatedDependencies[0]` | `DA9D3EE5DF54` |

![图 7　44 条记录全部匹配，Commons Collections 和 Tomcat WebSocket 的三方完整散列逐项一致](../../../reports/vulnerable/screenshots/SHA三方一致性验证.png)

Tomcat WebSocket 位于 `tomcat-embed-core-8.5.31.jar` 的关联列表中。核对时读取 WebSocket 自身的路径和散列。后续判断漏洞归属时，仍需区分 WebSocket 与 Core。

### 1.6 验收结论

按[测试计划](test-plan.md)第 4 节，只有能在输入目录和报告中唯一定位、三方 SHA-256 一致的 JAR 才计入覆盖数。本次覆盖率为 **44 ÷ 44 × 100% = 100%**。

| 验收项 | 预期 | 实际 | 判定 |
|---|---:|---:|---|
| 唯一匹配且三方哈希一致 | 44/44 | 44/44 | 通过 |
| 遗漏文件 | 0 | 0 | 通过 |
| 哈希不一致 / 缺失 | 0 / 0 | 0 / 0 | 通过 |
| 重复记录 / 重复哈希 | 0 / 0 | 0 / 0 | 通过 |
| 输入目录额外文件 / 报告额外文件 | 0 / 0 | 0 / 0 | 通过 |

![图 8　最终输入覆盖率为 100%，各项差异均为 0，TC-FUNC-001 通过](../../../reports/vulnerable/screenshots/最终输入覆盖率统计.png)

[TC-FUNC-001 验收汇总](../../../reports/vulnerable/run-01/TC-FUNC-001/TC-FUNC-001-summary.csv)与图 8 一致。**本次通过仅涵盖输入文件的可追溯性。** 组件身份与版本见第 2 节，固定样本检出结果见第 3 节，负例与全量告警复核见第 4 节。

## 2. TC-FUNC-002　组件、版本与模块归属核对

**待复核（REVIEW REQUIRED）。** DC 输出的 14 个 Maven PURL 均与 Gradle 坐标一致，但只覆盖 44 个组件中的 14 个。26 条顶层记录均能在原始 JSON 中找到与 Gradle 完全一致的版本值。其余 18 条关联记录缺少独立标识，部分 CPE 还存在产品或版本差异，暂不能确认全部组件的识别结果。

### 2.1 确认组件坐标与报告记录

复用 TC-FUNC-001 已通过三方 SHA-256 核对的 44 个 JAR。以 [Gradle 清单](../../../reports/vulnerable/reports/dependency-files.csv)中的 `groupId:artifactId:version` 为基准，按路径和 SHA-256 定位 [DC 原始 JSON](../../../reports/vulnerable/run-01/main/dependency-check-report.json) 中的文件。图 9 的 `MissingExpectedPURL = 0` 表示基准清单为每个组件都提供了预期 PURL。

![图 9　Gradle 清单有 44 个不同坐标，组名、组件名、版本和预期 PURL 均无缺失](../../../reports/vulnerable/screenshots/组件坐标统计.png)

分别读取顶层和关联记录自身的 PURL、CPE 与版本证据。每列按具有该字段的文件数统计，同一文件可同时具有多类标识。

| DC 记录类型 | 文件数 | 有 PURL | 有 CPE | 有版本证据 |
|---|---:|---:|---:|---:|
| 顶层记录 | 26 | 14 | 19 | 26 |
| 关联记录 | 18 | 0 | 0 | 0 |
| **合计** | **44** | **14** | **19** | **26** |

[坐标基准汇总](../../../reports/vulnerable/run-01/TC-FUNC-002/component-baseline-summary.csv) · [44 个文件的识别明细](../../../reports/vulnerable/run-01/TC-FUNC-002/dc-component-identification.csv) · [标识覆盖统计](../../../reports/vulnerable/run-01/TC-FUNC-002/identification-summary.csv)

<details>
<summary>图 10–12　逐项查看 44 个文件的标识及汇总</summary>

![图 10　组件明细上半部分，列出记录类型、PURL 数、CPE 数和版本证据](../../../reports/vulnerable/screenshots/44个组件文件信息1.png)

![图 11　组件明细续表，含 Tomcat JDBC、Juli、Embed EL 和 Validation API](../../../reports/vulnerable/screenshots/44个组件文件信息2.png)

![图 12　26 条顶层记录和 18 条关联记录的标识覆盖统计](../../../reports/vulnerable/screenshots/组件标识情况统计.png)

</details>

### 2.2 比较 Maven PURL 与 Gradle 坐标

将报告中的 Maven PURL 拆分为组名、组件名和版本，与[预期坐标逐项比较](../../../reports/vulnerable/run-01/TC-FUNC-002/purl-comparison.csv)。图 13 显示 `Match` 14 条、`NoPURL` 30 条，无坐标不一致或多 PURL 记录。

| 指标 | 计算方式 | 结果 |
|---|---|---:|
| PURL 覆盖率 | 有 PURL 的组件数 ÷ 全部组件数 | 14/44（31.82%） |
| 已输出 PURL 一致率 | 坐标完全匹配数 ÷ 有 PURL 的组件数 | 14/14（100%） |

![图 13　PURL 对照结果为 14 条匹配、30 条缺失](../../../reports/vulnerable/screenshots/purl覆盖以及情况.png)

[缺少 PURL 的 30 个组件](../../../reports/vulnerable/run-01/TC-FUNC-002/missing-purl.csv)分为两组。12 个顶层文件仍有 CPE 和版本证据，可继续核对。18 个关联文件只确认了文件归属，不能直接沿用顶层文件的产品和版本。

<details>
<summary>图 14　缺少 PURL 的文件及其归并位置</summary>

![图 14　12 条顶层记录仍有 CPE 和版本证据，18 条关联记录列出所属顶层文件](../../../reports/vulnerable/screenshots/缺少purl组件情况.png)

</details>

### 2.3 核对版本证据

先按[版本对照表](../../../reports/vulnerable/run-01/TC-FUNC-002/version-evidence-comparison.csv)统计，再回到 JSON 的 `evidenceCollected.versionEvidence` 逐项检查候选值及来源。下文的 `dependencies` 下标均从 0 开始。

| 图 15 与 CSV 的分类 | 数量 | 原始报告复核结果 |
|---|---:|---|
| `ExactMatch` | 21 | 去重后仅有一个版本值，与 Gradle 一致 |
| `MatchWithOtherCandidates` | 3 | MySQL Connector/J、Tomcat JDBC、Tomcat Annotations API 均包含 Gradle 版本，另有其他候选值 |
| `VersionReview` | 2 | Spring Core 和 Spring TX 的文件证据使用小写 `release`，Manifest 证据保留大写 `RELEASE` |
| `BundledReview` | 18 | 关联记录没有独立版本证据，未列入图 15 的顶层清单 |

![图 15　26 条顶层记录的版本对照，Spring TX 和 Spring Core 在汇总中标为 VersionReview](../../../reports/vulnerable/screenshots/version%20evidence对照.png)

**截图与原始报告的差异。** 图 15 和[版本复核清单](../../../reports/vulnerable/run-01/TC-FUNC-002/version-review.csv)仅列出 `4.3.17.release`。查看 `dependencies[19]`（Spring Core）和 `dependencies[20]`（Spring TX），两条记录还包含来自 `Manifest / Implementation-Version` 的 `4.3.17.RELEASE`。因此，汇总表显示 24/26 条含精确版本，按原始 JSON 的全部候选值复核为 **26/26**。候选值中包含正确版本，仍需核对 CPE 实际采用的版本。

### 2.4 核对 CPE 产品与版本

[映射统计](../../../reports/vulnerable/run-01/TC-FUNC-002/cpe-summary.csv)显示，44 个组件中有 19 个输出 CPE，25 个未输出。9 个组件对应多个 CPE，共有 31 条映射。以下按**映射条数**比较 CPE 的 `version` 字段与 Gradle 版本，20 条完全一致，11 条需结合 `update` 和 JAR 元数据复核。

![图 16　19 个组件共 31 条 CPE 映射，其中 20 条版本精确匹配、11 条待复核](../../../reports/vulnerable/screenshots/cpe情况统计.png)

| 涉及组件 | Gradle 版本 | CPE 版本及更新字段 | 条数 | 核对结果 |
|---|---|---|---:|---|
| Spring Boot、Spring TX、Spring Core | `1.5.13.RELEASE`、`4.3.17.RELEASE` | `1.5.13` 或 `4.3.17`，`update=release` | 5 | 后缀拆到更新字段，原统计仍计入待复核 |
| Hibernate Validator | `5.3.6.Final` | `5.3.6`，`update=*` | 2 | CPE 未保留 `.Final` |
| MySQL Connector/J | `8.0.8-dmr` | `8.0.8`，`update=*` | 3 | JAR 的 `Implementation-Version` 保留 `-dmr`，三条 CPE 均省略该后缀 |
| Tomcat Annotations API | `8.5.31` | `3.0`，`update=*` | 1 | CPE 与构件版本不同，需区分 Servlet 规范版本与 Tomcat 组件版本 |

[31 条 CPE 映射](../../../reports/vulnerable/run-01/TC-FUNC-002/cpe-comparison.csv) · [11 条版本差异](../../../reports/vulnerable/run-01/TC-FUNC-002/cpe-version-review.csv) · [9 个多 CPE 组件](../../../reports/vulnerable/run-01/TC-FUNC-002/multiple-cpe-review.csv)

<details>
<summary>图 17–18　查看厂商、产品、版本及待复核映射</summary>

![图 17　按 Gradle 组件列出全部 CPE 的厂商、产品、版本和更新字段](../../../reports/vulnerable/screenshots/cpe映射情况.png)

![图 18　上半部分为多 CPE 组件，下半部分为 11 条版本差异](../../../reports/vulnerable/screenshots/cpe待人工复核情况.png)

</details>

### 2.5 复核重点组件与模块归属

结合[重点组件明细](../../../reports/vulnerable/run-01/TC-FUNC-002/key-components.csv)、[Gradle 依赖树](../../../reports/vulnerable/reports/dependency-tree.txt)和[归并记录](../../../reports/vulnerable/run-01/TC-FUNC-001/dc-expanded-dependencies.csv)，检查同产品的不同版本、不同模块及归并关系。

| 样本 | 证据与判定 |
|---|---|
| Groovy | `dependencies[2]` 为 `groovy 2.4.15`，`[3]` 为 `groovy-all 2.4.12`。两者均映射到 `apache:groovy`，版本证据与各自 JAR 一致，核对时保留两个独立坐标 |
| MySQL Connector/J | `dependencies[15]` 的版本候选为 `8.0.8` 和 `8.0.8-dmr`。JAR 标题为 `MySQL Connector Java`，按 JDBC 驱动核对，不能据此认定存在 MySQL 服务端 |
| Spring Boot 与 Tomcat | `spring-boot-starter-tomcat 1.5.13.RELEASE` 归并在 Spring Boot 下。实际的 `tomcat-embed-core` 和 `tomcat-embed-websocket` 均为 `8.5.31`，WebSocket 记录见 `dependencies[22].relatedDependencies[0]`。Core 的告警需另核所属模块 |

![图 19　Commons Collections、Groovy、Jackson Databind 和 MySQL Connector/J 的 PURL、CPE 与版本证据](../../../reports/vulnerable/screenshots/重点组件识别结果.png)

以下三项保留原问题编号，供后续核对公告及具体告警。

| 编号 | 原始记录 | 待复核事项 |
|---|---|---|
| ISSUE-001 | `dependencies[21]` | `tomcat-annotations-api` 的文件版本为 `8.5.31`。JAR 清单中 `javax/servlet/` 段的规范版本为 `3.0`、实现版本为 `3.0.FR`，DC 输出 `apache:tomcat:3.0`。需核对告警采用的版本范围 |
| ISSUE-002 | `dependencies[1]` | Commons Collections 3.2 同时映射到 `commons_collections` 和 `commons_net`。两条 CPE 的版本都为 `3.2`，仍需确认告警对应的产品 |
| ISSUE-003 | `dependencies[7]` 至 `[9]` | Jackson Annotations、Core 和 Databind 有交叉映射。Databind 的 PURL 与 JAR 内 `pom.properties` 均保留 `2.8.11.1`，CPE 还列出 `jackson-core` 和 `jackson-modules-java8`，需按模块核对 |

### 2.6 验收结论

| 验收项 | 实际结果 | 判定 |
|---|---|---|
| 已输出的 Maven PURL | 14/14 与 Gradle 坐标一致，覆盖 14/44 个组件 | 已输出部分通过 |
| 顶层记录的版本证据 | 26/26 含 Gradle 版本，其中 5 条有其他候选值或大小写变体 | 版本值已核实 |
| CPE 版本与产品归属 | 31 条映射中 11 条版本字符串不同，另有跨产品、跨模块候选 | 待复核 |
| 关联文件的独立身份 | 18/18 个文件的散列已核实，均缺少独立 PURL、CPE 和版本证据 | 证据不足 |

**本项保留待复核状态。** TC-FUNC-001 已确认全部输入可追溯。本项复用原扫描并抽查 JAR 元数据，未对 18 个归并文件逐个独立扫描。上述映射差异不直接计入误报或漏报。第 3 节核对已知漏洞检出情况，第 4.5 节逐项复核上述映射问题。


## 3. TC-FUNC-004　已知漏洞检出与漏报验证

**正例复测通过（3/3）。** 主扫描检出了 3 个正例的 CVE，其中 2 个直接命中目标 JAR。Tomcat WebSocket 归并在 Core 下，关闭归并后才看到目标 JAR 的独立告警。两次扫描均未报告 3 个负例指定的 CVE。

> 本节沿用 `run-01/TC-FUNC-004/` 的归档编号，覆盖[测试计划](test-plan.md)第 4 节中 TC-FUNC-003 的正例和 TC-FUNC-004 的固定负例。编号按计划第 7 节和实际归档保留。固定负例的最终判定和全量告警复核见本文第 4 节。

### 3.1 核对六条样本的预期结果

以“组件坐标及版本 + 指定 CVE”为一条样本。P1–P3 预期检出，N1–N3 预期不检出。负例只针对表中指定的 CVE。

| 样本 | 目标组件 | 实际版本 | 指定 CVE | 本分支修复版本 | 预期 |
|---|---|---|---|---|---|
| P1 | `groovy-all` | 2.4.12 | CVE-2020-17521 | [2.4.21](https://github.com/advisories/GHSA-rcjj-h6gh-jf3r) | 检出 |
| P2 | `tomcat-embed-websocket` | 8.5.31 | CVE-2018-8034 | [8.5.32](https://tomcat.apache.org/security-8.html#Fixed_in_Apache_Tomcat_8.5.32) | 检出 |
| P3 | `jackson-databind` | 2.8.11.1 | CVE-2019-12086 | [2.8.11.4](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.8) | 检出 |
| N1 | `groovy-all` | 2.4.12 | CVE-2015-3253 | [2.4.4](https://groovy-lang.org/security.html#CVE-2015-3253) | 不检出 |
| N2 | `tomcat-embed-core` | 8.5.31 | CVE-2018-1336 | [8.5.31](https://tomcat.apache.org/security-8.html#Fixed_in_Apache_Tomcat_8.5.31) | 不检出 |
| N3 | `jackson-databind` | 2.8.11.1 | CVE-2018-7489 | [2.8.11.1](https://github.com/advisories/GHSA-cggj-fvv3-cqwv) | 不检出 |

![图 20　六条样本的原始基准，P3 修复版本尚未修正](../../../reports/vulnerable/screenshots/已知漏洞测试基准.png)

**P3 基准修正。** 图 20 和[原始基准](../../../reports/vulnerable/run-01/TC-FUNC-004/known-cve-baseline.csv)记录的是 `2.8.11.3`。[Jackson 2.8 发布记录](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.8)将该修复列在 `2.8.11.4` 下。[复核基准](../../../reports/vulnerable/run-01/TC-FUNC-004/known-cve-reviewed-baseline.csv)仅改动这一字段，受测版本、CVE 和预期结果保持不变。

<details>
<summary>图 21–25　核对 Groovy、Tomcat 和 Jackson 的版本边界</summary>

![图 21　Groovy 正例在 2.4.21 修复](../../../reports/vulnerable/screenshots/Groovy正例官方公告.png)

![图 22　Groovy 负例在 2.4.4 修复](../../../reports/vulnerable/screenshots/Groovy负例官方公告.png)

图 23 截取的是 Tomcat **8.0** 分支，仅用于核对 WebSocket 客户端这一功能范围。测试版本属于 **8.5** 分支。按 [Apache Tomcat 公告](https://tomcat.apache.org/security-8.html)，P2 的受影响范围截至 8.5.31，N2 截至 8.5.30，故同为 8.5.31 的两个样本预期不同。

![图 23　Tomcat 8.0 分支公告中的 WebSocket 客户端说明](../../../reports/vulnerable/screenshots/Tomcat正例官方公告.png)

![图 24　下半部分为 Tomcat 8.5.31 修复记录，N2 影响范围截至 8.5.30](../../../reports/vulnerable/screenshots/Tomcat负例官方公告.png)

![图 25　Jackson Databind 2.8.11.4 发布记录列出 CVE-2019-12086](../../../reports/vulnerable/screenshots/Jackson官方修复记录.png)

</details>

### 3.2 确认样本输入与扫描条件

复用 TC-FUNC-001 的[三方哈希对照](../../../reports/vulnerable/run-01/TC-FUNC-001/three-way-hash-comparison.csv)。六条样本对应 4 个不同的 JAR，[输入核验结果](../../../reports/vulnerable/run-01/TC-FUNC-004/sample-component-verification.csv)均为 `Verified`。只有 P2 的 WebSocket 文件属于关联记录，其余样本均能直接定位到顶层记录。

主扫描使用 DC 13.1.0 和本地 NVD 数据，关闭自动更新、OSS Index、Central 和 RetireJS。[数据源记录](../../../reports/vulnerable/run-01/TC-FUNC-004/scan-data-source.json)显示 NVD 最后检查时间为北京时间 2026-12-16 18:52:41，最后修改时间为 `2026-12-16T10:17:53Z`。扫描参数未额外指定抑制文件。

[主扫描参数](../../../reports/vulnerable/run-01/main/scan-arguments.txt) · [扫描日志](../../../reports/vulnerable/run-01/main/scan.log) · [JSON 报告](../../../reports/vulnerable/run-01/main/dependency-check-report.json) · [HTML 报告](../../../reports/vulnerable/run-01/main/dependency-check-report.html)

<details>
<summary>图 26–27　查看六条样本的文件归属和主扫描参数</summary>

![图 26　六条样本均通过输入核验，P2 为关联记录](../../../reports/vulnerable/screenshots/测试样本漏洞验证.png)

![图 27　主扫描的 NVD 时间戳、输入目录和分析器设置](../../../reports/vulnerable/screenshots/扫描数据源信息.png)

</details>

### 3.3 对照项目检出与目标组件命中

在[主扫描的 300 条漏洞关联](../../../reports/vulnerable/run-01/TC-FUNC-004/reported-vulnerabilities.csv)中检索六个指定编号，再按 SHA-256 核对每条告警所属的 JAR。项目出现次数包含目标文件、归并父记录和其他文件的命中，同一正例只计一次。

| 样本 | 项目出现次数 | 目标 JAR 直接命中 | 归并父记录命中 | 主扫描判定 |
|---|---:|---:|---:|---|
| P1 · Groovy All | 3 | 1 | 0 | 目标组件直接检出 |
| P2 · Tomcat WebSocket | 2 | 0 | 1 | Core 与 JDBC 报告，WebSocket 归属待核 |
| P3 · Jackson Databind | 1 | 1 | 0 | 目标组件直接检出 |
| N1、N2、N3 | 各 0 | 各 0 | 各 0 | 均未出现指定告警 |

![图 28　按项目检索，三个正例分别出现 3、2、1 次，负例均为 0](../../../reports/vulnerable/screenshots/已知漏洞项目级别检索.png)

![图 29　按组件核对，P1 和 P3 直接命中，P2 标为 BundledDetectionReview](../../../reports/vulnerable/screenshots/已知漏洞组件级别对照.png)

[项目级统计](../../../reports/vulnerable/run-01/TC-FUNC-004/project-cve-check.csv) · [目标 CVE 的原始记录](../../../reports/vulnerable/run-01/TC-FUNC-004/target-cve-records.csv) · [组件级对照](../../../reports/vulnerable/run-01/TC-FUNC-004/component-cve-comparison.csv)

### 3.4 关闭归并复核 Tomcat WebSocket

主报告的 `dependencies[22].relatedDependencies[0]` 是 WebSocket。图 30 中，指定 CVE 只出现在 Core 和 JDBC 的顶层记录里。仅凭文件的归并位置，无法确认 Core 下的告警属于 WebSocket。

![图 30　P2 的两条告警分别属于 Core 和 JDBC，WebSocket 位于 Core 的关联列表](../../../reports/vulnerable/screenshots/Tomcat归并漏洞复核.png)

对照扫描通过[配置文件](../../../reports/vulnerable/run-01/TC-FUNC-004/unbundled/unbundled.properties)设置 `analyzer.dependencybundling.enabled=false`。核对[对照条件](../../../reports/vulnerable/run-01/TC-FUNC-004/control-verification.csv)和[归并统计](../../../reports/vulnerable/run-01/TC-FUNC-004/bundling-comparison.csv)，两次扫描均使用 DC 13.1.0，44 个输入文件的路径及 SHA-256 集合一致，NVD 时间戳相同，退出码均为 0。

| 核对项 | 主扫描 | 关闭归并复测 |
|---|---|---|
| 顶层记录 / 关联记录 | 26 / 18 | 44 / 0 |
| P2 目标 JAR | 归并在 Core 下，无独立告警 | `dependencies[40].vulnerabilities[15]` 直接命中 |
| 目标 JAR 直接检出的正例 | 2/3（P1、P3） | 3/3（P1、P2、P3） |
| 负例指定告警 | 0 条 | 0 条 |

![图 31　关闭归并后 P2 变为直接检出，其余五条样本的目标组件判定不变](../../../reports/vulnerable/screenshots/归并关闭后的样本前后对照.png)

[六条样本前后对照](../../../reports/vulnerable/run-01/TC-FUNC-004/unbundled-cve-comparison.csv) · [复测参数](../../../reports/vulnerable/run-01/TC-FUNC-004/unbundled/scan-arguments.txt) · [复测日志](../../../reports/vulnerable/run-01/TC-FUNC-004/unbundled/scan.log) · [复测 JSON](../../../reports/vulnerable/run-01/TC-FUNC-004/unbundled/dependency-check-report.json) · [复测 HTML](../../../reports/vulnerable/run-01/TC-FUNC-004/unbundled/dependency-check-report.html)

### 3.5 核对同一 CVE 的多组件关联

[重复关联明细](../../../reports/vulnerable/run-01/TC-FUNC-004/repeated-cve-associations.csv)和 [CPE 对照](../../../reports/vulnerable/run-01/TC-FUNC-004/cve-association-review.csv)显示，主扫描中 P1 和 P2 的编号均对应多个组件。对照复测 JSON 后，保留以下两项待核问题。

| 问题编号 | 主扫描 | 关闭归并复测 | 需核实的归属 |
|---|---|---|---|
| ISSUE-004 · P1 | `groovy-all`、`groovy`、`groovy-xml` | 另有 `groovy-templates`，共 4 个文件 | 四个文件中，固定正例只计 `groovy-all 2.4.12`，其余模块分别核实 |
| ISSUE-005 · P2 | Core、JDBC | Core、JDBC、WebSocket | WebSocket 直接命中。Core 和 JDBC 仍有同编号告警，需单独核实适用性 |

[Tomcat 六个模块的复测明细](../../../reports/vulnerable/run-01/TC-FUNC-004/tomcat-unbundled-review.csv)中，Annotations API、Embed EL 和 Juli 均未报告 P2 指定编号。多组件出现同一编号不能直接计为误报。

<details>
<summary>图 32–33　查看主扫描的多组件关联及复测中的 Tomcat 模块归属</summary>

![图 32　主扫描中 Groovy 三条、Tomcat 两条关联及各自的 CPE](../../../reports/vulnerable/screenshots/CPE多组件关联复核.png)

![图 33　关闭归并后，Tomcat 的六个模块中有三个报告 P2 指定编号](../../../reports/vulnerable/screenshots/Tomcat独立模块漏洞归属.png)

</details>

### 3.6 验收结论

| 验收项 | 实际结果 | 判定 |
|---|---|---|
| 主扫描正例检出 | 项目级 3/3，目标 JAR 直接命中 2/3 | P2 保留归并记录，复测单列 |
| 关闭归并后的正例检出 | TP = 3，FN = 0，样本召回率 100%，漏报率 0% | 仅复测的三个正例通过 |
| 固定负例 | 两次扫描均无指定告警，3 条均为 `TN-Candidate` | 本阶段保留候选，最终判定见第 4.2 节 |
| 全量告警 | 已提取主扫描记录 | 精确率和误报占比见第 4.4 节 |

![图 34　复测确认三个正例为 TP，三个负例仍为候选真阴性](../../../reports/vulnerable/screenshots/已知漏洞最终检验结果.png)

[最终对照表](../../../reports/vulnerable/run-01/TC-FUNC-004/known-cve-final-comparison.csv)与[统计汇总](../../../reports/vulnerable/run-01/TC-FUNC-004/TC-FUNC-004-summary.csv)中的 **6/6** 表示复测输出符合六条预期。图 34 保留样本复测时的候选分类。第 4.2 节补充本地数据库与抑制规则核查后，再判定三个负例。复测结果不覆盖主扫描，也不据此推算整体检测准确率。

## 4. TC-FUNC-003　负例验证与全量告警复核

**固定负例通过（0/3 误报），主扫描仍有 43 条告警待判定。** 第 3 节的三个候选负例经复核均确认为真阴性。另按主扫描实际报告的 300 条告警统计，117 条适用、140 条误报、43 条待核。已判定的 257 条中，误报占 **54.47%**。

[离线筛选明细](../../../reports/vulnerable/run-01/TC-FUNC-003/TC003-review.html) · [完整复核表](../../../reports/vulnerable/run-01/TC-FUNC-003/vulnerability-review.csv) · [待核清单](../../../reports/vulnerable/run-01/TC-FUNC-003/review-required.csv) · [指标汇总](../../../reports/vulnerable/run-01/TC-FUNC-003/TC-FUNC-003-summary.csv)

### 4.1 确认复核范围

本节沿用 `run-01/TC-FUNC-003/` 的归档编号，对应[测试计划](test-plan.md)第 6 节的两张表。表 A 从预先选定的样本出发，检查不应出现的告警是否出现。表 B 从主报告实际发出的告警出发，检查每条告警是否属于所列组件。两张表分别计数。

复用第 3 节的[主扫描](../../../reports/vulnerable/run-01/main/dependency-check-report.json)和[关闭归并复测](../../../reports/vulnerable/run-01/TC-FUNC-004/unbundled/dependency-check-report.json)。两次扫描的 DC 版本均为 13.1.0，输入均为同一批 44 个 JAR，NVD 时间戳一致，退出码均为 0。

| 报告 | 组件与 CVE 关联数 | 不同 CVE 数 | 本节用途 |
|---|---:|---:|---|
| 主扫描 | 300 | 226 | 表 A 的基准结果、表 B 的全部告警 |
| 关闭归并复测 | 427 | 226 | 辅助核对模块归属，新增的 127 条关联不并入表 B |

[两次扫描对照](../../../reports/vulnerable/run-01/TC-FUNC-003/scan-comparison.csv)显示，主扫描的 300 条关联在复测中全部保留。新增关联均对应主报告已有的 CVE。

### 4.2 核实三个固定负例（表 A）

图 34 将 N1–N3 标为 `TN-Candidate`。本节根据[修订后的样本基准](../../../reports/vulnerable/run-01/TC-FUNC-004/known-cve-reviewed-baseline.csv)，逐项检查[本地数据库记录](../../../reports/vulnerable/run-01/TC-FUNC-003/sample-db-ranges.csv)、报告中的产品标识、版本范围和[抑制规则核查结果](../../../reports/vulnerable/run-01/TC-FUNC-003/fixed-samples.csv)。三个编号均有对应产品记录，受测版本均在受影响范围之外。

| 样本 | 组件与版本 | 指定 CVE | 版本边界与抑制核查 | 两次扫描判定 |
|---|---|---|---|---|
| N1 | `groovy-all 2.4.12` | [CVE-2015-3253](https://www.groovy-lang.org/security.html) | 2.4 分支的受影响版本列至 2.4.3，未发现对应编号的抑制规则 | 均未告警，TN |
| N2 | `tomcat-embed-core 8.5.31` | [CVE-2018-1336](https://tomcat.apache.org/security-8.html) | 8.5 分支的受影响范围截至 8.5.30，未发现对应编号的抑制规则 | 均未告警，TN |
| N3 | `jackson-databind 2.8.11.1` | [CVE-2018-7489](https://github.com/advisories/GHSA-cggj-fvv3-cqwv) | 2.8 分支的上界排除 2.8.11.1。基础规则第 365 条仅匹配 `jackson.dataformat` 组，目标属于 `jackson.core` 组 | 均未告警，TN |

**固定负例误报率（FPR）为 0 / (0 + 3) = 0%。** 该分母只包含三个预设负例。主扫描的 P2 仍无法独立归属到 WebSocket，保留待核。关闭归并后，六条样本得到 TP 3、TN 3、FP 0、FN 0，复测样本的准确率和召回率均为 100%。

### 4.3 核对主报告告警并去重

将[原始告警清单](../../../reports/vulnerable/run-01/TC-FUNC-003/vulnerability-inventory.csv)与主报告逐条对照。图 35 显示，300 条记录均来自 NVD，组件组名、名称、版本、CVE 和 SHA-256 均无缺失。

![图 35　主报告和导出清单均为 300 条，五项关键字段无缺失](../../../reports/vulnerable/screenshots/漏洞完整性验证.png)

按 `groupId:artifactId:version + CVE` 去重，同一组件与同一 CVE 没有重复记录。按 CVE 编号去重后得到 226 个编号。两种统计相差的 74 条来自跨组件关联，仍须按组件分别核对。

| 每个 CVE 关联的组件数 | 不同 CVE 数 | 需复核的告警数 |
|---|---:|---:|
| 仅 1 个组件 | 162 | 162 |
| 多个组件 | 64 | 138 |
| **合计** | **226** | **300** |

[去重统计](../../../reports/vulnerable/run-01/TC-FUNC-003/deduplication-summary.csv) · [组件级清单](../../../reports/vulnerable/run-01/TC-FUNC-003/component-unique-vulnerabilities.csv) · [项目级清单](../../../reports/vulnerable/run-01/TC-FUNC-003/project-unique-vulnerabilities.csv) · [跨组件统计](../../../reports/vulnerable/run-01/TC-FUNC-003/cross-component-summary.csv) · [64 个跨组件编号](../../../reports/vulnerable/run-01/TC-FUNC-003/multiple-component-cves.csv)

<details>
<summary>图 36–38　查看去重结果、跨组件关联和 17 个组件的告警分布</summary>

![图 36　44 个输入组件中有 17 个产生告警，组件级去重后保留 300 条](../../../reports/vulnerable/screenshots/漏洞去重统计.png)

![图 37　64 个 CVE 对应 138 条跨组件告警](../../../reports/vulnerable/screenshots/跨组件漏洞统计.png)

![图 38　17 个组件的告警分布，Tomcat JDBC 和 Core 各有 61 条](../../../reports/vulnerable/screenshots/各组件漏洞警告分布.png)

</details>

### 4.4 判定告警归属并计算指标（表 B）

按主报告列出的具体 JAR 判定。复核表记录了公告或修复依据、组件版本、模块归属和判定理由。产品、模块或版本明确不符时计误报。归并关系无法拆分、公告范围冲突或证据不足时保留待核。未验证业务调用或运行配置，不能仅凭这一点排除告警。

| 指标 | 计算依据 | 结果 |
|---|---|---:|
| 告警总数 | 117 条适用 + 140 条误报 + 43 条待核 + 0 条未检查 | 300 条 |
| 判定覆盖率 | 已判定 257 条 ÷ 全部 300 条 | 85.67% |
| 已判定告警精确率 | 适用 117 条 ÷ 已判定 257 条 | 45.53% |
| 已判定告警误报占比 | 误报 140 条 ÷ 已判定 257 条 | 54.47% |

若余下 43 条最终全部适用，全部告警中的误报占比为 140/300（46.67%）。若全部判为误报，则为 183/300（61.00%）。这个范围仅反映待核项对结果的影响。

[组件告警分布](../../../reports/vulnerable/run-01/TC-FUNC-003/component-alert-distribution.csv) · [组件判定汇总](../../../reports/vulnerable/run-01/TC-FUNC-003/component-summary.csv) · [判定原因统计](../../../reports/vulnerable/run-01/TC-FUNC-003/review-categories.csv)

<details>
<summary>展开查看 17 个组件的适用、误报与待核数量</summary>

| 组件 | 版本 | 告警 | 适用 | 误报 | 待核 |
|---|---|---:|---:|---:|---:|
| tomcat-embed-core | 8.5.31 | 61 | 45 | 5 | 11 |
| tomcat-jdbc | 8.5.31 | 61 | 0 | 61 | 0 |
| jackson-databind | 2.8.11.1 | 59 | 52 | 0 | 7 |
| tomcat-annotations-api | 8.5.31 | 38 | 0 | 35 | 3 |
| spring-core | 4.3.17.RELEASE | 27 | 0 | 21 | 6 |
| mysql-connector-java | 8.0.8-dmr | 19 | 0 | 11 | 8 |
| spring-boot | 1.5.13.RELEASE | 9 | 4 | 3 | 2 |
| snakeyaml | 1.17 | 8 | 8 | 0 | 0 |
| h2 | 1.4.197 | 5 | 2 | 0 | 3 |
| hibernate-validator | 5.3.6.Final | 4 | 3 | 0 | 1 |
| commons-collections | 3.2 | 2 | 0 | 1 | 1 |
| logback-core | 1.1.11 | 2 | 1 | 0 | 1 |
| groovy | 2.4.15 | 1 | 1 | 0 | 0 |
| groovy-all | 2.4.12 | 1 | 1 | 0 | 0 |
| groovy-xml | 2.4.15 | 1 | 0 | 1 | 0 |
| jackson-annotations | 2.8.0 | 1 | 0 | 1 | 0 |
| jackson-core | 2.8.11 | 1 | 0 | 1 | 0 |
| **合计** | — | **300** | **117** | **140** | **43** |

</details>

### 4.5 复核同一 CVE 在不同组件上的判定

**Tomcat JDBC 与 Core 各报告 61 个 CVE，编号完全相同，判定却不同。** 以 [CVE-2023-41080 的修复记录](https://github.com/apache/tomcat/commit/4998ad745b67edeadefe541c94ed029b53933d3b)为例，[关键类位置](../../../reports/vulnerable/run-01/TC-FUNC-003/class-locations.csv)显示 `FormAuthenticator` 位于 Core。[复核表](../../../reports/vulnerable/run-01/TC-FUNC-003/vulnerability-review.csv)将 Core 的 `REV-219` 记为适用，将 JDBC 的 `REV-158` 记为模块错配。

按同样方法回查第 2、3 节的五项问题。以下结论均限于主报告中列出的 JAR。

| 问题 | 复核结果 |
|---|---|
| ISSUE-001 · [Tomcat Annotations](../../../reports/vulnerable/run-01/TC-FUNC-003/tomcat-annotation-comparison.csv) | 该 JAR 的 15 个类均为注解类。CPE 的 `3.0` 与 Servlet 规范版本一致，构件版本为 `8.5.31`。38 条中 35 条判为错配，3 条缺少独立来源 |
| ISSUE-002 · [Commons Collections](../../../reports/vulnerable/run-01/TC-FUNC-003/commons-groovy-review.csv) | `REV-070` 涉及 [Commons Net](https://commons.apache.org/proper/commons-net/security.html)，归到 Collections 判为产品错配。另一条 `REV-069` 仍待核 |
| ISSUE-003 · [Jackson](../../../reports/vulnerable/run-01/TC-FUNC-003/jackson-association-review.csv) | 同一编号涉及的[维护方记录](https://github.com/FasterXML/jackson-modules-java8/issues/90)指向 Java 8 时间模块。Annotations 和 Core 的 `REV-003`、`REV-004` 判为错配，Databind 的 `REV-005` 因来源分歧待核 |
| ISSUE-004 · [Groovy](../../../reports/vulnerable/run-01/TC-FUNC-003/commons-groovy-review.csv) | P1 在 `groovy-all` 和 `groovy` 下分别记为适用。`groovy-xml` 及其归并的 Templates 未包含对应实现，`REV-251` 判为错配 |
| ISSUE-005 · [Tomcat WebSocket](../../../reports/vulnerable/run-01/TC-FUNC-003/tomcat-cve-set-comparison.csv) | P2 在复测中直接命中 WebSocket。主扫描中 JDBC 的 `REV-130` 判为错配，Core 的 `REV-191` 无法与归并的 WebSocket 唯一区分，仍待核 |

[MySQL Connector/J](../../../reports/vulnerable/run-01/TC-FUNC-003/mysql-connector-review.csv) 的 19 条中，11 条涉及其他产品或连接器，8 条仍需确认是否覆盖 `8.0.8-dmr`。Spring Core 的 27 条中，21 条归属其他模块，6 条涉及跨模块边界。两者的待核项均未计入误报。

[JAR 内容统计](../../../reports/vulnerable/run-01/TC-FUNC-003/jar-evidence.csv) · [组件间 CVE 交集](../../../reports/vulnerable/run-01/TC-FUNC-003/cve-set-summary.csv) · [Tomcat CPE 对照](../../../reports/vulnerable/run-01/TC-FUNC-003/tomcat-cpe-review.csv) · [Jackson 汇总](../../../reports/vulnerable/run-01/TC-FUNC-003/jackson-summary.csv)

### 4.6 验收结论

| 验收项 | 实际结果 | 判定 |
|---|---|---|
| 三个固定负例 | 3 个真阴性，0 个误报 | 通过 |
| 主报告全量检查 | 300 条均有复核理由，0 条未检查 | 测量完成 |
| 组件级适用性 | 257 条已判定，43 条待核 | 部分待复核 |
| 已判定告警误报占比 | 140/257（54.47%），其中 Tomcat JDBC 和 Annotations 合计 96 条误报 | 按计划报告实测值，不设通过阈值 |

[43 条待核记录](../../../reports/vulnerable/run-01/TC-FUNC-003/review-required.csv)中，9 条涉及公告范围冲突，8 条涉及里程碑版本，8 条涉及归并归属，其余 18 条涉及跨模块边界、旧分支或来源不足等问题。后续按 `ReviewId` 追踪，结合 `ReportIndex` 和 `UnbundledIndex` 回查两份 JSON，数组下标从 0 开始。

**归档校验。** [输入哈希清单](../../../reports/vulnerable/run-01/TC-FUNC-003/input-sha256.csv)中两份扫描 JSON 的 SHA-256 均与当前文件一致。清单中 `vulnerability-review.csv` 的哈希以 `8211dd01` 开头，当前文件以 `befe917e` 开头，版本差异原因待查。当前复核表的 300 条记录均能按报告下标、文件散列和 CVE 对应到两份 JSON，分类计数与组件汇总一致。

本次结论限于固定样本和主报告中的组件级告警。三个负例的 FPR 与已判定告警中的误报占比使用不同分母，不能据此推算全项目的误报率、召回率或准确率。
