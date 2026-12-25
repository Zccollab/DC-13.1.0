# Vulnerable Spring Boot App 漏洞检测准确性与误报率测试计划

**TP-DVSB-01 · V2.0 · 2026-12-25**  
**被测工具**　OWASP Dependency-Check（DC）13.1.0 Core，经独立 CLI 调用  
**进度**　已核对本地输入，已拟定对照样本。13.1.0 主扫描与漏洞判定待执行。

## 1. 测试目标和方针

对同一批运行时 JAR 进行一次基准扫描，用两组独立统计回答三个问题。

| 需要回答的问题 | 从哪里开始核对 | 主要指标 |
|---|---|---|
| 已知受影响的组件版本，DC 能否报出指定漏洞？ | 从公告确认的 3 个正例出发，在报告里查找 | 正例命中数、样本召回率、漏报明细 |
| 已明确排除的版本，DC 是否仍然报警？ | 从公告确认的 3 个负例出发，在报告里查找 | 负例误报数、样本误报率（FPR） |
| 使用者收到的告警中，有多少条经核实属于误报？ | 从本次报告的全部去重告警出发，逐条回查公告 | 已判定告警误报占比、精确率、判定覆盖率 |

**范围**　只判断公开漏洞与组件、版本、模块的关联。业务是否调用相关方法、运行配置是否满足触发条件另列备注，不据此否定组件级提示。无需启动应用、执行攻击示例、修改源码或升级依赖。沿用前两项工程的基础验证方法，工作重点放在 TC-FUNC-003 和 TC-FUNC-004。

## 2. 本轮输入与执行前提

| 项目 | 已核对的事实或本轮约定 |
|---|---|
| 固定提交 | [kiview/damn-vulnerable-spring-boot-app](https://github.com/kiview/damn-vulnerable-spring-boot-app/tree/c95c4f5c3ff9304356b7a53f83f0eaa973e76a87) · `c95c4f5c3ff9304356b7a53f83f0eaa973e76a87` |
| 工程构建 | [build.gradle](https://github.com/kiview/damn-vulnerable-spring-boot-app/blob/c95c4f5c3ff9304356b7a53f83f0eaa973e76a87/build.gradle) 使用 Spring Boot 1.5.13.RELEASE。Gradle Wrapper 为 5.3.1。跳过仓库内置的 DC 5.2.1 插件 |
| 工程目录 | `D:\实习\sca-experiments\experiment-04\damn-vulnerable-spring-boot-app` |
| 基准证据 | `D:\实习\PRD-platform\reports\vulnerable\reports\` 下的 `project-version.txt`、`dependency-tree.txt`、`dependency-files.csv` 及收集日志 |
| 实际输入 | 工程下 `build\all-dependencies\`。Gradle 的 `runtimeClasspath` 清单含 44 个不同坐标，7 个直接依赖、37 个纯传递依赖。计划编写时已双向核对文件名和 SHA-256，44/44 一致 |
| 版本隔离 | `experiment-04\reports\dependency-check-report.json` 根目录旧报告的引擎为 13.0.1-SNAPSHOT，仅作历史资料。新结果建议存入 `D:\实习\PRD-platform\reports\vulnerable\run-01\` |

**执行顺序**

1. 复核提交、清单和输入哈希，确认依赖树无未解析项。直接复用一致的 44 个 JAR。若输入变化，先查明来源，必要时在 JDK 8 会话重新解析并另存基准。排除构建插件、测试专用依赖和旧报告。
2. 在查看新报告前，保存第 3 节的 CSV、冻结时间和 SHA-256。固定本地 NVD 数据副本及更新时间，核对样本公告和数据收录情况。保留数据缺项记录，不因结果不理想更换样本。
3. 按既有环境用 JDK 25 运行独立 DC 13.1.0，仅扫描上述 JAR 目录。沿用离线参数 `--noupdate --disableOssIndex --disableCentral --disableRetireJs`，用 `--data` 指向快照副本，输出 JSON、HTML 和日志。记录实际命令、分析器、数据来源、抑制规则和退出码，日志中去除密钥。
4. 本轮仅统计 NVD 范围内的 CVE，不加人工白名单，不合并 OSV 或 OSS Index 结果。仓库的 `falsePositives.xml` 为空规则集。核对 JSON 的 `scanInfo.engineVersion`、扫描时间和异常信息，确认关键分析器正常完成后再计分。

## 3. 预先确定的正负样本

每个样本只判断一个“组件坐标及版本 × CVE”组合。负例仅表示表中这条 CVE 不适用于该版本，组件仍可能有其他漏洞。

| 样本 | 实际组件和版本 | 指定漏洞 | 公告依据和预期 |
|---|---|---|---|
| P1 | groovy-all 2.4.12 | [CVE-2020-17521](https://github.com/advisories/GHSA-rcjj-h6gh-jf3r) | [Apache Groovy](https://groovy-lang.org/security.html) 在 2.4.21 修复，包级公告明确包含 groovy-all。应报 |
| P2 | tomcat-embed-websocket 8.5.31 | [CVE-2018-8034](https://tomcat.apache.org/security-8.html) | 8.5 分支受影响范围为 8.5.0 至 8.5.31，含上界。应报，核对 WebSocket 模块 |
| P3 | jackson-databind 2.8.11.1 | [CVE-2019-12086](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.8) | [包级公告](https://advisories.gitlab.com/maven/com.fasterxml.jackson.core/jackson-databind/CVE-2019-12086/)与 2.8 分支发布记录支持该版本受影响，2.8.11.3 修复。应报 |
| N1 | groovy-all 2.4.12 | [CVE-2015-3253](https://groovy-lang.org/security.html) | 2.4.4 已修复。此版本不应报 |
| N2 | tomcat-embed-core 8.5.31 | [CVE-2018-1336](https://tomcat.apache.org/security-8.html) | 8.5 分支影响至 8.5.30，当前版本恰为修复版本。不应报 |
| N3 | jackson-databind 2.8.11.1 | [CVE-2018-7489](https://github.com/advisories/GHSA-cggj-fvv3-cqwv) | 当前版本恰为 2.8 分支修复版本。保留第四段版本号，不应报 |

配套 `DVSB-expected-cves.csv` 保存完整坐标、文件哈希、预期与依据。P1/N1 检查同一直接依赖对不同公告的判断，P2/N2 检查同产品的模块与版本边界，P3/N3 检查传递依赖的四段版本号。三组是针对性用例，不能代表所有依赖的统计分布。

## 4. 测试用例

沿用现有编号。先固定六条预期，再读取同一份报告。建议按 001 → 002 → 004 → 003 执行，先完成固定样本，再扩展到完整告警清单。

### TC-FUNC-001　输入覆盖核对

**目的**　排除文件漏扫导致的判断偏差。

| 步骤 | 操作 | 预期结果 |
|---|---|---|
| 1 | 将清单、实际输入与报告按文件路径和 SHA-256 对照，递归检查 `dependencies` 和 `relatedDependencies` | 每个输入能定位到报告证据。内嵌、归并、重复和额外记录单列 |
| 2 | 列出未匹配、哈希不一致和归属不明项 | 目标为 44/44 可追溯。报告顶层记录数可以少于 44 |

### TC-FUNC-002　组件、版本与模块归属核对

**目的**　判断 DC 将实际 JAR 识别成了哪个产品和版本，为漏洞判定提供依据。

| 步骤 | 操作 | 预期结果 |
|---|---|---|
| 1 | 以 Gradle 最终坐标为基准，对照 PURL、JAR 元数据、版本证据和 CPE | 区分 groovy-all 2.4.12 与 groovy 2.4.15，保留 MySQL 的 8.0.8-dmr 后缀和 Jackson 的四段版本 |
| 2 | 核查 Tomcat 多模块、Starter 与实际引擎、Connector/J 与数据库服务端 | 能追溯每条告警的实际对象。缺少 PURL 时查其他证据，标识错误和漏洞误报分开记录 |

### TC-FUNC-003　已知漏洞检出与漏报验证

**目的**　用报告之外的公告发现漏报，防止只检查已经报出的漏洞。

| 步骤 | 操作 | 预期结果 |
|---|---|---|
| 1 | 逐条检索 P1 至 P3 的坐标、版本和 CVE，对照 JSON 与 HTML，核实归并关系 | 三条均在正确组件下命中。只在其他模块看到相同 CVE 不能直接算命中 |
| 2 | 对未命中项核对输入、识别、数据库、抑制规则与归并记录 | 有效扫描中确认缺失记 FN，记录原因。目标 3/3 命中。数据源缺项与引擎匹配错误分别说明 |

### TC-FUNC-004　负例验证与全量告警复核

**目的**　检验已排除的版本会不会报警，并估算实际报告中误报告警的占比。

| 步骤 | 操作 | 预期结果 |
|---|---|---|
| 1 | 确认 N1 至 N3 的目标已正确识别、分析有效、相关 CVE 数据可用，检查是否关联 | 目标为 0/3 误报。识别失败、数据缺失或被抑制而无法验证的负例不计 TN |
| 2 | 提取全部有效 NVD 告警，保留原始证据，按第 5 节去重。优先复核六条对照、Tomcat 各模块、MySQL 驱动和 Commons Collections，再覆盖其余记录 | 每条告警有唯一编号、坐标、CVE 和报告位置。未列入六条样本的告警也要核实 |
| 3 | 逐条查维护方公告、分支修复记录及包级公告，写明产品、模块、版本边界与判定理由 | 分为确认适用、确认误报、待复核。列出尚未检查的数量，汇总误报类型及对应证据 |

## 5. 判定规则与典型争议

按 `groupId:artifactId:version + CVE` 统计。重复依赖路径及同一漏洞的已确认别名只计一次。不同模块分别核实，不能只按 CVE 去重。归并记录无法定位时保留原告警编号并记待复核，不将一条产品级告警复制给所有子模块。

| 观察到的情况 | 判定办法 |
|---|---|
| 公告明确涵盖该组件及版本，DC 已报告 | 真阳性 TP。运行配置、代码是否调用另记 |
| 公告明确排除该版本，或有证据证明产品、模块不对应，DC 仍报告 | 假阳性 FP。记录版本边界、产品错配或模块错配 |
| 预设正例确认受影响，有效主扫描未报告 | 假阴性 FN。保留漏报事实，另查具体原因 |
| 有效负例确认不受影响，DC 未报告 | 真阴性 TN。其他未报警的 JAR 不自动成为 TN |
| 公告只写产品、模块归属不清或来源冲突 | 待复核。列出缺少的证据，不强行归入 TP 或 FP |

**Tomcat 模块示例。** 本地 WebSocket 包位于 `tomcat-embed-websocket`，UTF-8 解码器位于 `tomcat-embed-core`。若 P2 只出现在 core 下，先查看关联依赖及 CPE。有歧义时保持输入、引擎和数据快照一致，仅关闭 Dependency Bundling 复测，独立保存报告。明确属于错误模块时分别记录错误告警和目标模块的漏报。复测只用于解释，不覆盖基准结果。

**源码注释示例。** `build.gradle` 对 `commons-collections:3.2` 标有 `// CVE`，对 `mysql-connector-java:8.0.8-dmr` 标有 `// FP`。两处都未给出足以判定的漏洞范围。必须逐条核实公告，不能把驱动的所有告警判为误报，也不能把它们全部忽略。

## 6. 指标及结论

**表 A　固定样本**　仅使用第 3 节的条目。每项同时写出分子、分母及无法判定数。

| 指标 | 公式 | 解释 |
|---|---|---|
| 样本召回率 | TP / (TP + FN) | 已知受影响样本中正确报出的比例 |
| 样本误报率 FPR | FP / (FP + TN) | 已知不受影响样本中错误报出的比例 |
| 样本准确率 Accuracy | (TP + TN) / (TP + TN + FP + FN) | 已判定样本中判断正确的比例，六条均判定后才给出完整样本结论 |

**表 B　实际报告**　单独统计去重告警总数 A、确认适用 T、确认误报 F、待复核 U、尚未检查 R。要求 A = T + F + U + R。

| 指标 | 公式 | 解释 |
|---|---|---|
| 判定覆盖率 | (T + F) / A | 全部告警中有充分证据完成判定的比例 |
| 已判定告警精确率 | T / (T + F) | 已判定告警中确认适用的比例 |
| 已判定告警误报占比 | F / (T + F) | 已判定告警中确认错误的比例，等于 1 − 精确率 |

若仍有未决记录，报告整体误报占比的可能范围为 `F/A` 至 `(F+U+R)/A`。例如仅作演算，100 条告警中确认适用 80 条、确认误报 10 条、待复核 10 条，则判定覆盖率为 90%，已判定告警误报占比为 10/90 ≈ 11.1%，整体可能范围为 10% 至 20%。

两张表统计对象不同，同一条记录可以在两表分别出现，禁止将两表计数相加。分母为零记 N/A。未建立全项目正负样本全集时，不发布全项目准确率、召回率或 FPR。若只完成优先项，明确标注局部复核结果。

## 7. 结束条件与交付

- **有效性**　关键分析器失败、数据库不可用、报告损坏或误用历史报告时，受影响部分记 BLOCKED。无法确认归属的条目记待复核，并列出缺口。
- **功能预期**　001 目标为 44/44 可追溯，002 目标为无确认错配，004 目标为 3 个正例全部命中，003 目标为 3 个负例均不误报。任何确认偏差均单列失败项，待复核项不能掩盖已确认的错误。
- **测量完成**　全量告警均有判定或明确的待复核原因，尚未检查数为 0，两张表可追溯至明细。对实际告警误报占比只报告实测值，无约定阈值时不设合格线。确认误报不自动等同于 DC 源码缺陷。
- **结论限制**　即使 3 个负例均正确，也只写“本次 3 个负例中误报 0 个”。如需估计更大范围的 FPR，应另行预先选取更多产品、分支和修复边界的独立负例。

| 建议保存位置 | 内容 |
|---|---|
| `run-01/baseline/` | 输入清单、依赖树、样本 CSV、冻结时间与哈希、环境与数据库快照标识 |
| `run-01/main/` | 主扫描命令、退出码、日志、JSON、HTML。诊断复测另存 `run-01/unbundled/` |
| `run-01/review/` | 输入对照、六条样本结果、全量告警复核表。每行保存坐标、CVE、预期、实际、结论、公告链接、报告位置和原因 |
| 项目 `test-executions.md` | 四项用例的状态、表 A 与表 B、典型误报和漏报、未决项及证据相对路径 |

**方法参考**　[DC 识别与匹配原理](https://dependency-check.github.io/DependencyCheck/general/internals.html) · [DC 报告解读](https://dependency-check.github.io/DependencyCheck/general/thereport.html) · [分类指标定义](https://developers.google.com/machine-learning/crash-course/classification/accuracy-precision-recall)
