# 测试用例｜Dependency-Check 核心功能

Spring PetClinic · `d8fcd11` ｜ DC 13.1.0 CLI ｜ V1.1 · 2026-12-21 ｜ 待执行

本文件集中维护五个用例。判定规则见[测试设计](test-plan.md)。每次执行时新建一份运行记录，实际结果、状态和证据路径写入测试报告。

## 测试用例表

首次执行前请完成下方的[一次性准备](#一次性准备)。五项检查复用同一次扫描结果，逐步检查说明可在表格下方展开。

| TC ID | Title | Preconditions | Steps | Test Data | Expected Result | Priority | Type |
|:---|:---|:---|:---|:---|:---|:---:|:---|
| TC-FUNC-001 | 依赖识别完整性 | 导出文件与 Maven 清单一致，扫描完成 | 1. 登记输入文件<br>2. 提取报告记录<br>3. 按路径和哈希匹配<br>4. 复核合并项 | 运行时 JAR、SHA-256、JSON 文件记录 | 每个输入文件均能对应到报告记录，覆盖率目标为 100%。额外记录有明确来源。 | P0 | 基准对照 |
| TC ID | Title | Preconditions | Steps | Test Data | Expected Result | Priority | Type |
|---|---|---|---|---|---|---|---|
| TC-FUNC-002 | 组件身份及版本识别准确性测试 | TC-FUNC-001 已完成，Maven 依赖基准及 DC JSON 报告可用 | 1. 通过 SHA-256 建立文件对应关系<br>2. 提取 Maven 组件坐标<br>3. 对比 DC Maven PURL<br>4. 核实组件名称及版本证据<br>5. 验证 CPE 产品及版本映射<br>6. 分析异常及未识别组件 | Maven Dependency Tree、JAR Metadata、PURL、Evidence、CPE、DC JSON Report | DC 输出的组件坐标及版本与基准一致，版本证据提取正确，已生成的 CPE 与实际产品及版本相符，异常及无法确认的组件得到单独记录 | P0 | Component Identification Accuracy Testing |
| TC-FUNC-003 | 已报告漏洞的适用性 | 报告有漏洞记录，版本与公告可核实 | 1. 提取漏洞<br>2. 核实别名<br>3. 检查版本边界及条件<br>4. 计算精确率 | 组件版本、CVE、维护方公告、评分来源 | 已报告的漏洞均适用于对应组件版本，确认误报为 0。证据不足项单列。 | P0 | 误报分析 |
| TC-FUNC-004 | 已知漏洞漏报 | 有完整组件清单、扫描时间和独立查询渠道 | 1. 查询全部组件<br>2. 核实应报项<br>3. 反查报告<br>4. 复核缺失项并计算召回率 | Maven 清单、OSV、官方公告、DC 报告 | 已确认应报项均能在报告中找到，漏报为 0。查询失败项单列。 | P0 | 漏报分析 |
| TC-FUNC-005 | 跨来源漏洞去重 | 两个 DC 来源均返回同一组件的同一漏洞 | 1. 确认重叠样本<br>2. 核实编号和别名<br>3. 比对两种报告<br>4. 核对汇总次数 | 来源记录、CVE 与 GHSA 映射、HTML、JSON | 同一组件版本的同一漏洞在唯一计数中只计一次，各来源可追溯。 | P1 | 去重验证 |
