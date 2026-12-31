# Spring PetClinic 压缩包扫描测试执行记录（ZIP、RAR、7z、TAR）

**ZIP 和 TAR 直接扫描通过，RAR 和 7z 直接扫描不通过。** ZIP 和 TAR 两组的 JAR 清单及漏洞告警均与基准一致。RAR 和 7z 两组均未识别出任何依赖，因此报告中的零告警无法证明包内组件没有漏洞。

## 1. 测试范围与判定标准

使用 OWASP Dependency-Check 13.1.0 分别扫描未压缩目录和四种归档文件，扫描前未手动解压。纳入对比的五组扫描均关闭自动更新，使用同一本地漏洞库目录 `D:\实习\dependency-check-data-13.1.0\TC-COMP-004-run-01`。

| 组别 | 执行日期 | 扫描输入路径 |
| --- | --- | --- |
| 未压缩目录（基准） | 2026-12-29 | `D:\实习\sca-experiments\experiment-06-compressed` |
| ZIP 包 | 2026-12-29 | `D:\实习\sca-experiments\experiment-06-compressed.zip` |
| RAR 包 | 2026-12-30 | `D:\实习\sca-experiments\experiment-06-compressed.rar` |
| 7z 包 | 2026-12-30 | `D:\实习\sca-experiments\experiment-06-compressed.7z` |
| TAR 包 | 2026-12-30 | `D:\实习\sca-experiments\experiment-06-compressed.tar` |

以未压缩目录为基准，按项目内相对路径和 SHA-256 核对 JAR，按组件 SHA-256、漏洞来源及漏洞编号核对告警。各压缩包的 JAR 清单和告警均须与基准逐项一致，额外记录须能说明来源。

## 2. 执行结果

| 核对项 | 未压缩目录 | ZIP 包 | RAR 包 | 7z 包 | TAR 包 |
| --- | ---: | ---: | ---: | ---: | ---: |
| JAR 文件记录数（含关联依赖） | 103 | 103 | 0 | 0 | 103 |
| 去重依赖数（报告摘要） | 136 | 136 | 0 | 0 | 136 |
| 存在漏洞的依赖数 | 7 | 7 | 0 | 0 | 7 |
| 漏洞告警数 | 102 | 102 | 0 | 0 | 102 |
| 扫描记录总数（含关联依赖） | 167 | 231 | 0 | 0 | 231 |
| 最终退出码 | 0 | 0 | 0 | 0 | 0 |
| 测试结论 | 基准 | **通过** | **不通过** | **不通过** | **通过** |

### 2.1 ZIP 扫描结果

103 条 JAR 记录和 102 条漏洞告警均与基准逐项匹配。ZIP 组在 `target/direct-dependencies/` 下的 Bootstrap、Font Awesome 和 H2 三个 JAR 内额外记录了 62 个 JavaScript 文件和 2 个 JSON 文件。这些文件的 SHA-256 均已出现在基准报告中，未增加去重依赖数或漏洞告警数。

首次扫描时，指定的数据目录中不存在漏洞库，且自动更新已关闭，程序以退出码 `13` 终止。改用基准组的漏洞库目录后重试成功。上表采用重试结果。

### 2.2 RAR 扫描结果

扫描日志第 104 行确认工具已找到 RAR 文件，第 490 行记录分析完成，第 612 行记录退出码为 `0`。但 JSON 报告中的 `dependencies` 数组为空，未识别出基准中的任何 JAR，未达到依赖识别完整性要求。

日志显示 OSS Index 分析器因缺少凭证而停用，未记录明确的 RAR 解压错误。现有证据不足以确定未识别依赖的具体原因。

### 2.3 7z 扫描结果

使用 `tar.exe -tf` 读取 7z 包内文件清单，确认其中包含 103 个 JAR，项目内相对路径与基准逐项一致。此项核验仅比对路径，未校验包内文件的 SHA-256。

扫描日志第 104 行确认工具已找到 7z 文件，第 490 行记录分析耗时 1 秒，第 612 行记录退出码为 `0`。JSON 报告中的 `dependencies` 数组为空，HTML 报告显示扫描记录数为 0。工具未识别出包内的 103 个 JAR，未达到依赖识别完整性要求。

### 2.4 TAR 扫描结果

TAR 组识别出 103 个 JAR，相对路径和 SHA-256 均与基准逐项一致。7 个存在漏洞的组件及其 102 条告警全部匹配，漏洞来源、编号和严重等级均无差异。

TAR 组比基准多出 64 条关联记录。其中，Bootstrap 包含 60 个 JavaScript 文件和 1 个 JSON 文件，Font Awesome 包含 1 个 JSON 文件，H2 包含 2 个 JavaScript 文件。这些文件的 SHA-256 均已出现在基准报告中，未增加去重依赖数或漏洞告警数。

首次扫描期间，Maven Central 查询多次超时。按基准组配置添加 `--disableCentral` 和 `--disableOssIndex` 后重新扫描，核对的 40 项配置均与基准一致。本次分析耗时 8 秒，退出码为 `0`。上表采用重试结果。

## 3. 测试附件

附件根目录为 `D:\实习\PRD-platform\reports\Compressed\`。下表按子目录列出原始报告和扫描日志。

| 组别及子目录 | HTML 报告 | JSON 报告 | 扫描日志 |
| --- | --- | --- | --- |
| 基准 `baseline/` | [查看报告](../../reports/Compressed/baseline/dependency-check-report.html) | [查看数据](../../reports/Compressed/baseline/dependency-check-report.json) | [查看日志](../../reports/Compressed/baseline/scan.log) |
| ZIP `zip-testing/` | [查看报告](../../reports/Compressed/zip-testing/dependency-check-report.html) | [查看数据](../../reports/Compressed/zip-testing/dependency-check-report.json) | [查看日志（含首次失败及重试）](../../reports/Compressed/zip-testing/scan.log) |
| RAR `rar-testing/` | [查看报告](../../reports/Compressed/rar-testing/dependency-check-report.html) | [查看数据](../../reports/Compressed/rar-testing/dependency-check-report.json) | [查看日志](../../reports/Compressed/rar-testing/scan.log) |
| 7z `7z-testing/` | [查看报告](../../reports/Compressed/7z-testing/dependency-check-report.html) | [查看数据](../../reports/Compressed/7z-testing/dependency-check-report.json) | [查看日志](../../reports/Compressed/7z-testing/scan.log) |
| TAR `tar-testing/` | [查看报告](../../reports/Compressed/tar-testing/dependency-check-report.html) | [查看数据](../../reports/Compressed/tar-testing/dependency-check-report.json) | [查看日志（含首次超时及重试）](../../reports/Compressed/tar-testing/scan.log) |
