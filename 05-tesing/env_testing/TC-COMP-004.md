# TC-COMP-004 · NVD API 更新与本地 H2 入库验证

| 项目 | Run 01 记录 |
| --- | --- |
| 验收结果 | **PASS** |
| 截图归档 | [Run 01 截图文件夹](../../reports/compatibility/TC-COMP-004/run-01/screenshots/) · 各步骤的 PNG 链接按预定文件名设置。 |
| 被测版本 | OWASP Dependency-Check 13.1.0，使用 TC-COMP-003 已验证的 Windows CLI |
| 测试日期 | 2026-12-16（北京时间） |
| 优先级 | P0 |
| 验收依据 | [测试计划](./test-plan.md) · [CLI 构建与启动基线](./TC-COMP-003.md) |

本用例验证首次更新能否从空数据目录开始，经过 NVD API 请求、Core 下载与处理，最终得到可以查询的本地 H2 漏洞数据库。Run 01 中，API 返回 HTTP 200，Core 完成全部 224 批处理，H2 只读查询返回 251,691 条 CVE 记录。四项验收均通过。

## S01　确认版本与空目录基线

**通过标准**　CLI 输出 13.1.0，退出码为 0。本轮专用数据目录在更新前为空，以排除历史数据库对结果的影响。

**实测**　18:37:41，源码标签为 `v13.1.0`，提交为 `0cc68ad305576088be943ce5f5c3b9cd1f4f7f9d`。`JAVA_HOME` 指向 `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.10002-hotspot`。运行 `dependency-check.bat --version` 输出 `dependency-check-cli version 13.1.0`，退出码为 0。数据目录 `D:\实习\dependency-check-data-13.1.0\TC-COMP-004-run-01` 的初始条目数为 0。**PASS**。[环境与目录基线](../../reports/compatibility/TC-COMP-004/run-01/01-baseline.txt) · [环境与空目录截图](../../reports/compatibility/TC-COMP-004/run-01/screenshots/01-baseline.png)

## S02　请求 NVD API 并核对响应

**通过标准**　从测试终端发起请求，收到 HTTP 200，响应中可解析出有效的 CVE 编号。

**实测**　18:40:34，PowerShell 携带 API Key 请求以下地址，仅取一条记录以验证连通性和响应格式。

```text
GET https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1
```

HTTP 状态为 `200`，响应中的总记录数为 `447948`，本次返回的样例为 `CVE-1999-0095`。本步完成了独立的接口检查，下一步由 Core 自行发起更新请求。**PASS**。[API 响应摘要](../../reports/compatibility/TC-COMP-004/run-01/02-nvd-api.txt) · [NVD API 响应截图](../../reports/compatibility/TC-COMP-004/run-01/screenshots/02-nvd-api.png)

## S03　由 Core 下载数据并初始化本地 H2

**通过标准**　在 S01 的空目录上执行 `--updateonly`，日志显示真实的 NVD 下载和批次处理，更新完成且退出码为 0。

**执行方式**　CLI 使用 `--data` 指向本轮专用目录，由 Dependency-Check 初始化 H2，分页获取并处理 NVD 记录。本轮关闭 RetireJS、KEV 和 hosted suppressions 更新，以便单独观察 NVD 更新。以下为本轮更新的等效命令，密钥通过当前终端的环境变量引用。

```powershell
.\cli\target\release\bin\dependency-check.bat --updateonly `
    --data 'D:\实习\dependency-check-data-13.1.0\TC-COMP-004-run-01' `
    --disableRetireJs --disableKnownExploited --disableHostedSuppressions `
    --nvdApiKey "$env:NVD_API_KEY"
```

**实测**　18:41:11 开始，18:52:58 结束。Core 报告本次更新涉及 447,948 条 NVD 记录，下载进度达到 `447,948/447,948 (100%)`。最后一批处理达到 `224/224 (100%)`，随后完成数据库整理，输出 `Check for updates complete`，进程退出码为 0。**PASS**。[Core 完整更新日志](../../reports/compatibility/TC-COMP-004/run-01/03-core-update.txt) · [Core 更新完成截图](../../reports/compatibility/TC-COMP-004/run-01/screenshots/03-core-update.png)

## S04　只读查询 H2，验证 CVE 已写入

**通过标准**　以只读方式打开本轮生成的 `odc.mv.db`，对 `VULNERABILITY` 表执行查询。CVE 行数须大于 0，样例须为有效 CVE 编号，H2 退出码须为 0。

```sql
SELECT COUNT(*) AS CVE_ROWS, MIN(CVE) AS SAMPLE_CVE
FROM VULNERABILITY
WHERE CVE LIKE 'CVE-%';
```

**实测**　18:53:11，打开 S01 数据目录下的 `odc.mv.db`，文件大小为 255,590,400 字节。查询返回以下结果，H2 退出码为 0。**PASS**。[数据库路径、SQL 与原始查询结果](../../reports/compatibility/TC-COMP-004/run-01/04-database-check.txt) · [H2 查询结果截图](../../reports/compatibility/TC-COMP-004/run-01/screenshots/04-database-check.png)

| CVE_ROWS | SAMPLE_CVE |
| ---: | --- |
| 251,691 | CVE-1999-0003 |

## 验收结论

**TC-COMP-004，Run 01 通过。** 同一轮的四份记录覆盖了初始空目录、有效 API 响应、Core 下载与处理，以及更新后可读取的 H2 数据。S03 的 447,948 是 API 下载记录数，S04 的 251,691 是本地表中满足查询条件的行数。本轮验收验证更新成功及数据库可用；两项计数的差异原因和逐条数据完整性尚未核验。
