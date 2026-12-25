# TC-COMP-005 · NVD 与 OSS Index 单 JAR 漏洞检测及集成测试

## 1. 测试目的

通过 CLI 调用 Dependency-Check Core 13.1.0，验证同一 JAR 在三种配置下的检测结果。A 组验证 NVD 能否按 CPE 匹配本地漏洞，B 组验证 OSS Index 能否按 PURL 检出直接查询 API 时返回的漏洞，C 组验证两个分析器同时启用时如何呈现共同命中的漏洞。

## 2. 测试样本

| 项目 | 样本记录 |
| --- | --- |
| 样本 | SAMPLE-001 · Apache Zeppelin JDBC，`zeppelin-jdbc-0.11.0.jar` |
| Maven 坐标 | `org.apache.zeppelin:zeppelin-jdbc:0.11.0` |
| PURL | `pkg:maven/org.apache.zeppelin/zeppelin-jdbc@0.11.0` |
| SHA-256 | `0DC0BC473EC3EBE4E8D14D594895F84C0ABCCD80B426F5C75ED8194D0FD88930` |
| 目标漏洞 | `CVE-2024-31864`，CVSS 9.8，修复版本 0.11.1。[GHSA-66j8-c83m-gj5f](https://github.com/advisories/GHSA-66j8-c83m-gj5f) |

## 3. 控制变量

| 变量 | 三组统一设置 |
| --- | --- |
| 运行环境 | Windows 11、PowerShell、JDK 25，使用 [TC-COMP-003 构建的 13.1.0 CLI](./TC-COMP-003.md)。实际 JDK 和 Maven 版本记入 `environment.txt`。 |
| 扫描样本 | 三组均扫描第 2 节的 JAR，以 SHA-256 核对文件。 |
| 本地数据库 | 复用 [TC-COMP-004 初始化的 H2 库](./TC-COMP-004.md)，目录为 `D:\实习\dependency-check-data-13.1.0\TC-COMP-004-run-01`。三组均使用 `--noupdate`。 |
| 远程查询 | 直接查询 API 和 B、C 组使用有效 PAT。三组均设置 `analyzer.ossindex.use.cache=false`，连续执行并记录时间，以便核对远程数据变化。 |
| 其他设置与输出 | 其他分析器和漏洞抑制规则保持一致，各组分别保存日志、HTML 和 JSON 报告。 |

通过 `--propertyfile` 加载下表配置，并核对日志中的分析器执行记录。

| 对照组 | 配置文件 | `analyzer.nvdcve.enabled` | `analyzer.ossindex.enabled` |
| --- | --- | --- | --- |
| A · 仅 NVD | `nvd-only.properties` | `true` | `false` |
| B · 仅 OSS Index | `oss-only.properties` | `false` | `true` |
| C · 联合扫描 | `combined.properties` | `true` | `true` |

## 4. 测试步骤与结果对照

| 步骤 | 预期结果 | 实际结果 | 判定 |
| --- | --- | --- | --- |
| S01　直接查询 OSS Index API | HTTP 200，响应中的 PURL 与样本一致，取得可供 B 组比对的漏洞列表。 | 2026-12-17 16:28（北京时间）返回 HTTP 200。PURL 与样本一致，列表含 1 条漏洞 `CVE-2024-31864`。[请求摘要](../../reports/compatibility/TC-COMP-005/oss-api/oss-api-status.txt) · [原始响应](../../reports/compatibility/TC-COMP-005/oss-api/oss-api-response.json) | PASS |
| S02　A 组独立扫描 | 识别样本 CPE，在本地 NVD 库中匹配到目标 CVE。 | OSS Index 已禁用，NVD CVE Analyzer 执行完成，退出码为 0。报告识别出 `zeppelin-jdbc-0.11.0.jar`，SHA-256 与样本一致，CPE 为 `cpe:2.3:a:apache:zeppelin:0.11.0:*:*:*:*:*:*:*`。命中 `CVE-2024-31864`，来源为 NVD，CVSS 3.1 评分为 9.8（CRITICAL）。[扫描日志](../../reports/compatibility/TC-COMP-005/nvd-only/scan.log) · [JSON 报告](../../reports/compatibility/TC-COMP-005/nvd-only/dependency-check-report.json) · [退出码](../../reports/compatibility/TC-COMP-005/nvd-only/exit-code.txt) | PASS |
| S03　B 组独立扫描 | 识别样本 PURL，完成远程查询，报告中的漏洞编号与 S01 响应一致。 | NVD CVE Analyzer 已禁用，Sonatype OSS Index Analyzer 执行完成，退出码为 0。报告识别出 `zeppelin-jdbc-0.11.0.jar`，SHA-256 与样本一致，PURL 为 `pkg:maven/org.apache.zeppelin/zeppelin-jdbc@0.11.0`。命中 1 条漏洞 `CVE-2024-31864`，来源为 `OSSINDEX`，CVSS 3.1 评分为 9.8（CRITICAL）。漏洞数量和编号均与 S01 一致。[扫描日志](../../reports/compatibility/TC-COMP-005/oss-only/scan.log) · [JSON 报告](../../reports/compatibility/TC-COMP-005/oss-only/dependency-check-report.json) · [退出码](../../reports/compatibility/TC-COMP-005/oss-only/exit-code.txt) | PASS |
| S04　C 组联合扫描：加载 `combined.properties`，扫描同一 JAR，按 CVE 编号比对三组报告，并检查目标条目的来源和引用。 | 两个分析器均执行，A、B 组命中的漏洞在联合报告中可追溯，共同命中的 CVE 无重复计数。 | 两个分析器均执行完成，退出码为 0。C 组保留了 A 组的全部 11 个 CVE。与 B 组共同命中的 `CVE-2024-31864` 仅有 1 条，来源为 `NVD`，其引用中含来源为 `OSSINDEX` 的 Sonatype Guide 链接。[扫描日志](../../reports/compatibility/TC-COMP-005/combined/scan.log) · [JSON 报告](../../reports/compatibility/TC-COMP-005/combined/dependency-check-report.json) · [退出码](../../reports/compatibility/TC-COMP-005/combined/exit-code.txt) | PASS |
| S05　对比 API 与三组报告 | 三组样本哈希一致，能按漏洞编号解释独立扫描与联合扫描的差异。 | 待汇总至 `comparison.md`。 | 待验证 |
| S06　归档证据 | 样本、配置、API 响应、各组日志与报告、截图及结论可对应到本轮测试。 | 已归档 S01 接口截图（FIG-01 至 FIG-03）、A/B/C 组扫描截图（FIG-04 至 FIG-15）和三组对照截图（FIG-16）。 | 待完成 |

## 5. 测试截图

| 编号 | 记录内容 | 截图文件 | 状态 |
| --- | --- | --- | --- |
| FIG-01 | OSS Index 网络连通性 | [FIG-01-network-connectivity.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-01-network-connectivity.png) | 已归档 |
| FIG-02 | API 查询的 HTTP 响应 | [FIG-02-http-response.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-02-http-response.png) | 已归档 |
| FIG-03 | API 返回的组件漏洞列表 | [FIG-03-vulnerability-results.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-03-vulnerability-results.png) | 已归档 |
| FIG-04 | A 组 NVD 扫描日志节选 | [FIG-04-nvd-scan-execution.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-04-nvd-scan-execution.png) | 已归档 |
| FIG-05 | A 组报告识别出 1 个 JAR，SHA-256 与原样本一致 | [FIG-05-component-verification.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-05-component-verification.png) | 已归档 |
| FIG-06 | A 组报告中的 Zeppelin 0.11.0 CPE 和 zeppelin-jdbc 0.11.0 PURL | [FIG-06-cpe-purl-identification.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-06-cpe-purl-identification.png) | 已归档 |
| FIG-07 | A 组命中 `CVE-2024-31864`，来源为 NVD，CVSS 3.1 评分为 9.8 | [FIG-07-nvd-vulnerability-detection.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-07-nvd-vulnerability-detection.png) | 已归档 |
| FIG-08 | NVD CVE Analyzer 已跳过，Sonatype OSS Index Analyzer 执行完成 | [FIG-08-oss-analyzer-verification.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-08-oss-analyzer-verification.png) | 已归档 |
| FIG-09 | B 组样本哈希与第 2 节一致，PURL 识别置信度为 HIGH | [FIG-09-oss-purl-identification.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-09-oss-purl-identification.png) | 已归档 |
| FIG-10 | B 组命中 1 条 OSSINDEX 漏洞 CVE-2024-31864，评分 9.8 | [FIG-10-oss-vulnerability-detection.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-10-oss-vulnerability-detection.png) | 已归档 |
| FIG-11 | S01 API 与 B 组 Core 报告的漏洞编号逐项比较一致 | [FIG-11-api-core-comparison.png](../../reports/compatibility/TC-COMP-005/screenshots/FIG-11-api-core-comparison.png) | 已归档 |
| FIG-12 | C 组日志中两个分析器均执行完成 | ![C 组日志中两个分析器均执行完成](../../reports/compatibility/TC-COMP-005/screenshots/FIG-12-combined-analyzer-verification.png) | 已归档 |
| FIG-13 | C 组识别到的样本及组件标识 | ![C 组识别到的样本及组件标识](../../reports/compatibility/TC-COMP-005/screenshots/FIG-13-combined-component-identidication.png) | 已归档 |
| FIG-14 | C 组报告中的目标 CVE 及其来源 | ![C 组报告中的目标 CVE 及其来源](../../reports/compatibility/TC-COMP-005/screenshots/FIG-14-combined-vulnerability-detection.png) | 已归档 |
| FIG-15 | 目标 CVE 的 OSS Index 引用 | ![目标 CVE 的 OSS Index 引用](../../reports/compatibility/TC-COMP-005/screenshots/FIG-15-vulnerability-enrichment.png) | 已归档 |
| FIG-16 | 三组报告的漏洞记录数与目标 CVE 条目数 | ![三组报告的漏洞记录数与目标 CVE 条目数](../../reports/compatibility/TC-COMP-005/screenshots/FIG-16-combined-comparison.png) | 已归档 |

## 6. Scan Results

| Verification Item | Group A | Group B | Group C |
| --- | --- | --- | --- |
| Exit Code | 0 | 0 | 0 |
| Dependency Count | 1 | 1 | 1 |
| SHA-256 Match | 与样本一致 | 与样本一致 | 与样本一致 |
| CPE Identification | Zeppelin 0.11.0（HIGHEST） | Zeppelin 0.11.0（HIGHEST） | Zeppelin 0.11.0（HIGHEST） |
| PURL Identification | zeppelin-jdbc 0.11.0（HIGH） | zeppelin-jdbc 0.11.0（HIGH） | zeppelin-jdbc 0.11.0（HIGH） |
| Target CVE Detected | 是 | 是 | 是 |
| NVD Vulnerability Records | 11 | 0 | 11 |
| OSSINDEX Vulnerability Records | 0 | 1 | 0 |
| Total Vulnerabilities | 11 | 1 | 11 |
| Target CVE Records | 1 | 1 | 1 |
| OSS Reference Enrichment | N/A | N/A | 是，目标 NVD 条目含 OSSINDEX 引用 |
| Scan Duration | 2 秒 | 3 秒 | 8 秒 |
| Test Status | PASS | PASS | PASS |

目标 CVE 为 `CVE-2024-31864`。漏洞记录按 JSON 报告中 `vulnerabilities[].source` 计数，条目中的引用单独核对。扫描耗时取各组日志的 `Analysis Complete`。[三组计数汇总](../../reports/compatibility/TC-COMP-005/combined/comparison-summary.csv)

## 7. Result Analysis

### 7.1 Group A — NVD Only

A 组日志显示 NVD CVE Analyzer 执行完成，OSS Index Analyzer 已跳过。样本匹配到产品级 CPE `cpe:2.3:a:apache:zeppelin:0.11.0:*:*:*:*:*:*:*`，置信度为 HIGHEST。报告列出 11 条 NVD 记录，其中 1 条为目标 `CVE-2024-31864`，CVSS 3.1 评分为 9.8（CRITICAL）。[A 组日志](../../reports/compatibility/TC-COMP-005/nvd-only/scan.log) · [A 组报告](../../reports/compatibility/TC-COMP-005/nvd-only/dependency-check-report.json)

### 7.2 Group B — OSS Index Only

B 组日志显示 NVD CVE Analyzer 已跳过，Sonatype OSS Index Analyzer 执行完成。Core 识别出的 PURL 为 `pkg:maven/org.apache.zeppelin/zeppelin-jdbc@0.11.0`（HIGH），与 S01 直接查询的坐标一致。API 与 Core 均只返回 `CVE-2024-31864`，评分均为 9.8。Core 将该条目的来源记为 `OSSINDEX`。本轮测试中，两种查询方式的漏洞数量、编号和评分均一致。[B 组日志](../../reports/compatibility/TC-COMP-005/oss-only/scan.log) · [B 组报告](../../reports/compatibility/TC-COMP-005/oss-only/dependency-check-report.json) · [S01 API 响应](../../reports/compatibility/TC-COMP-005/oss-api/oss-api-response.json)

## 8. 生成文件

[用例归档目录](../../reports/compatibility/TC-COMP-005/)已包含 API 查询记录、三组扫描日志与报告，以及 FIG-01 至 FIG-16 共 16 张截图。以下为计划归档结构，配置、日志和截图中的凭据须脱敏。

```text
TC-COMP-005/
├── environment.txt
├── sample-sha256.txt
├── configs/
│   ├── nvd-only.properties
│   ├── oss-only.properties
│   └── combined.properties
├── oss-api/
│   ├── oss-api-status.txt
│   └── oss-api-response.json
├── nvd-only/
│   ├── scan.log
│   ├── dependency-check-report.html
│   └── dependency-check-report.json
├── oss-only/
│   ├── scan.log
│   ├── dependency-check-report.html
│   └── dependency-check-report.json
├── combined/
│   ├── scan.log
│   ├── dependency-check-report.html
│   └── dependency-check-report.json
├── screenshots/
└── comparison.md
```
