# TC-COMP-002 — Dependency-Check Core 9.0.0 NVD 数据源兼容性测试

## 1. 用例基本信息

| 项目 | 内容 |
| --- | --- |
| 测试编号 | TC-COMP-002 |
| 测试模块 | OWASP Dependency-Check Core / NVD 数据更新 |
| 测试类型 | 兼容性测试 / 外部数据源连通性测试 |
| 优先级 | P0 |
| 被测版本 | 9.0.0 Release（`v9.0.0`） |
| 测试人员 | 陈镇沐 |
| 测试日期 | 2026-12-15 |
| 执行轮次 | Run 01、Run 02 |
| 总体状态 | FAIL（NVD API 更新失败；数据解析与完整入库验证受阻） |
| 归档日期 | 2026-12-16 |

## 2. 测试目的与范围

本用例旨在验证 Dependency-Check Core 9.0.0 在 JDK 21 环境下能否访问当前 NVD（National Vulnerability Database）数据源，获取漏洞数据、解析响应并将漏洞记录写入本地 H2 数据库，为后续漏洞扫描及 Core 功能封装提供依据。

测试分为以下环节：

1. 通过 PowerShell 直接请求 NVD API，验证当前网络条件下的接口可达性及响应情况。
2. 通过 Dependency-Check Core 执行 NVD 更新，验证 Core 自身的数据获取能力。
3. 检查返回数据的解析与 H2 数据库初始化结果。
4. 调查 NVD Data Feed 的维护更新情况，并明确其与 Core 9.0.0 的兼容性是否已经得到实测验证。

本用例不验证具体漏洞扫描准确率、Spring Boot 集成或 Web 端功能；单次 API 请求成功不等同于完整数据库更新成功。

## 3. 测试环境与前置条件

| 环境项 | 已知配置 / 待核实信息 |
| --- | --- |
| 操作系统 | Windows 11 |
| Shell | PowerShell |
| JDK | Eclipse Temurin 21.0.11 LTS（本阶段配置） |
| Maven | 3.9.7（实际构建环境以 TC-COMP-001 日志为准） |
| Dependency-Check Core | 9.0.0 |
| 源码目录 | `D:\实习\DependencyCheck-9.0.0`（原测试计划路径，以实际执行目录为准） |
| NVD API | `https://services.nvd.nist.gov/rest/json/cves/2.0` |
| NVD API Key | 已申请；各轮是否实际传入有效密钥以配置记录为准，文档不记录密钥原文 |
| 本地数据库 | H2 |
| 数据库实际路径 | `D:\实习\dependency-check-data-9.0.0\odc.mv.db` |
| 网络 / 代理配置 | VPN/无Java 独立代理配置 |
| Git Commit | c12375ba837c2284cb75b2b50c37ab63a7d2a466 |

前置条件：已获取 Core 9.0.0 源码及可调用的构建产物，具备访问外部数据源的网络条件。构建兼容性证据参见 [TC-COMP-001.md](TC-COMP-001.md)。

## 4. 测试输入、步骤及结果

### 4.1 测试输入（Test Sample）

| 输入项 | 内容 |
| --- | --- |
| 被测程序 | Dependency-Check Core 9.0.0 |
| 外部数据 | 测试时 NVD CVE API 返回的 JSON 数据 |
| 响应样本 | [nvd-response.json](../../../reports/compatibility/TC-COMP-002/run-01/nvd-response.json) |
| API 请求参数 | 以原始命令为准，待补充 |
| 数据库 | 本轮配置的本地 H2 数据库 |
| Data Feed | 作为候选更新方式进行调查；具体 URL、数据包版本及元数据待补充 |

### 4.2 测试步骤及预期结果

| 步骤 | 操作 | 预期结果 |
| --- | --- | --- |
| S01 | 使用 PowerShell 直接访问 NVD API | API 返回成功响应 |
| S02 | 检查 NVD JSON 响应 | 获得可解析的 CVE JSON 数据 |
| S03 | 使用 Core 执行首次 NVD 数据更新 | 正常获取漏洞数据并完成更新 |
| S04 | 再次执行 Core NVD 更新 | 更新成功，不再出现 HTTP 403 |
| S05 | 验证 Core 对 NVD 数据的解析 | 成功解析获取的漏洞数据 |
| S06 | 验证 H2 漏洞数据库初始化 | 漏洞数据完整写入且可查询 |
| S07 | 检查 Data Feed 的维护更新情况 | 获得维护方、更新时间及数据格式证据 |
| S08 | 验证 Core 9.0.0 对当前 Data Feed 的读取能力 | 成功下载、解析并导入数据 |

## 5. 执行记录及实际输出

### 5.1 Run 01 — NVD API 连通性与首次 Core 更新

#### 5.1.1 执行内容

通过 PowerShell 直接访问 NVD API，保存接口连通性
记录与 JSON 响应，再通过 Core 执行 NVD 数据更新。

#### 5.1.2 实际执行命令

```powershell
& $DC `
    --updateonly `
    --nvdApiKey "$env:NVD_API_KEY" `
    --data $data `
    --log "$evidence\nvd-update.log"

$updateExitCode = $LASTEXITCODE

Write-Host "Exit Code: $updateExitCode"
```

#### 5.1.3 实际测试结果

| 检查项 | 实际结果 |
| --- | --- |
| PowerShell 直接请求 | 成功（待复核） |
| API 响应文件 | nvd-response.json |
| Core 更新 | HTTP 403 |
| 退出码 | 8 |

#### 5.1.4 测试截图

图 1：NVD API 连通性验证

![NVD API Connectivity](../../../reports/compatibility/TC-COMP-002/run-01/screenshots/01-nvd-connectivity.png)

图 2：Core NVD 更新异常

![NVD Update Failure](../../../reports/compatibility/TC-COMP-002/run-01/screenshots/02-nvd-update.png)

#### 5.1.5 本轮测试判定

**测试状态：** FAIL

PowerShell 直接请求与 Core 内部请求表现不同，
Core 未能完成预期的 NVD 数据更新。

### 5.2 Run 02 — Core NVD 更新复测

**执行内容：** 再次执行 Core NVD 数据更新，观察是否仍出现相同错误。

#### 5.2.1 实际执行命令

```powershell
& $DC `
    --updateonly `
    --nvdApiKey "$env:NVD_API_KEY" `
    --data $data `
    --log "$evidence\nvd-update.log"

$updateExitCode = $LASTEXITCODE

Write-Host "Exit Code: $updateExitCode"
```

**与 Run 01 的配置差异：** 无

此前记录中的异常输出摘录：

```text
Caused by: io.github.jeremylong.openvulnerability.client.nvd.NvdApiException: NVD Returned Status Code: 403
        at io.github.jeremylong.openvulnerability.client.nvd.NvdCveClient.next(NvdCveClient.java:327)
        at org.owasp.dependencycheck.data.update.NvdApiDataSource.processApi(NvdApiDataSource.java:315)
        ... 6 common frames omitted
```

| 检查项 | 历史记录 / 实际结果 |
| --- | --- |
| Core 更新 | HTTP 403 |
| 退出码 | 8（此前终端记录） |
| H2 文件 | 历史记录约 24 KB；具体文件名、大小及所属轮次待核对 |
| 数据更新完成 | 未完成 |
| 证据目录 | `reports/compatibility/TC-COMP-002/run-02/` |

**本轮判定：FAIL。** 复测仍未实现预期的完整 NVD 更新。

### 5.3 归档校对命令（非历史测试执行命令）

以下命令仅用于检查已保存的证据，不重新运行 NVD 更新，不修改原始文件。

```powershell
$evidence = 'D:\实习\PRD-platform\reports\compatibility\TC-COMP-002'

# 查看各轮证据文件及时间
Get-ChildItem $evidence -Recurse -File |
    Select-Object FullName, Length, LastWriteTime

# 核对 API 响应是否为可解析的 JSON，以及是否包含 CVE 记录
$response = Get-Content "$evidence\run-01\nvd-response.json" -Raw |
    ConvertFrom-Json -ErrorAction Stop
$response | Select-Object format, version, totalResults, resultsPerPage, timestamp
@($response.vulnerabilities | Where-Object { $_.cve.id }).Count
$response.vulnerabilities | Select-Object -First 3 |
    ForEach-Object { $_.cve.id }

# 查看两轮更新日志是否包含 HTTP 403 或相关异常；不输出整行以减少泄密风险
foreach ($run in @('run-01', 'run-02')) {
    $log = Join-Path $evidence "$run\nvd-update.log"
    if (Test-Path $log -PathType Leaf) {
        [PSCustomObject]@{
            Run = $run
            Http403 = [bool](Select-String -Path $log -Pattern 'Status Code:\s*403|HTTP\s*403' -Quiet)
            NvdApiException = [bool](Select-String -Path $log -Pattern 'NvdApiException' -Quiet)
        }
    }
}
```

说明：JSON 可解析且包含 CVE ID，仅能证明 PowerShell 样本有效；`totalResults` 也不代表实际下载或入库的记录数量。退出码须以当时终端记录或显式记录的进程退出码为准。

## 6. 测试证据及截图

本文档按 `PRD-platform/docs/05-tesing/env_testing/TC-COMP-002.md` 的目录层级设置相对链接（若将 `05-tesing` 更名为 `05-testing`，链接层级不变）。

| 证据编号 | 原始文件 | 说明 |
| --- | --- | --- |
| E01 | [nvd-connectivity.txt](../../../reports/compatibility/TC-COMP-002/run-01/nvd-connectivity.txt) | PowerShell 请求及连通性记录 |
| E02 | [nvd-response.json](../../../reports/compatibility/TC-COMP-002/run-01/nvd-response.json) | API 响应样本 |
| E03 | [Run 01 — nvd-update.log](../../../reports/compatibility/TC-COMP-002/run-01/nvd-update.log) | 首轮 Core 更新日志 |
| E04 | [Run 02 — nvd-update.log](../../../reports/compatibility/TC-COMP-002/run-02/nvd-update.log) | 第二轮 Core 更新日志 |
| E05 | 数据库文件信息 / 截图（待补充） | H2 文件名、大小、更新时间等 |
| E06 | [Run 01 截图目录](../../../reports/compatibility/TC-COMP-002/run-01/screenshots/) | 实际截图文件名待核对 |
| E07 | [9.0.0 阶段环境记录](../../../reports/archive/9.0.0/environment.txt) | 阶段归档时的 Java、Maven 等环境信息，非每轮独立执行记录 |

## 7. 异常与问题分析

| 问题编号 | 对应步骤 | 实际现象 | 影响 | 处理状态 |
| --- | --- | --- | --- | --- |
| ISSUE-NVD-001 | S03、S04 | Core 请求 NVD API 返回 HTTP 403 | 无法完成本轮 NVD 数据更新 | 已记录；根因未确认 |
| ISSUE-NVD-002 | S06 | 数据库文件已出现，但完整漏洞记录未得到验证 | 无法确认数据库满足扫描前置条件 | 验证受阻 |
| ISSUE-NVD-003 | S07、S08 | 当前 Data Feed 维护情况与旧版 Core 兼容性缺少完整证据 | 无法确认替代更新方式可用 | 待后续版本验证 |

### 7.1 API 连通性与 Core 更新能力的区别

PowerShell 直接访问 NVD API 成功，表明该次直接请求具备访问能力，但不能说明 Core 内部使用的请求方式、分页行为、请求频率、密钥传递及代理配置完全一致。

异常堆栈显示错误发生在 NVD API 客户端获取数据的过程中。HTTP 403 表示请求被拒绝，当前证据不足以确定拒绝原因。可能影响因素包括 API Key 配置、请求限制、网络与代理差异，以及旧版本客户端与当前 API 的交互行为；上述因素均为待验证假设，而非已确认根因。

### 7.2 数据解析及 H2 存储能力

NVD API 请求失败后，本轮未完成完整的数据获取与导入流程。即使生成 H2 文件，也不能仅凭文件大小认定漏洞数据库已经初始化成功，或认定数据库内部一定没有漏洞记录。

因此，当前证据不能证明 Core 9.0.0 无法解析 2026 年发布的 CVE 数据，也不能证明 H2 数据库本身与 JDK 21 不兼容。

### 7.3 Data Feed 维护及兼容性确认

NVD API 与 Data Feed 属于不同的数据更新路径，应分别验证。后续需记录 Data Feed 的具体提供方、下载地址、最近更新时间、数据格式及实际导入结果。

根据后续项目要求，保留 NVD API 和 Data Feed 两种数据更新方式，并支持通过配置切换；API 不稳定时，可在 Data Feed 完成有效性及兼容性验证后考虑将其作为默认更新方式。本阶段未证明当前 Data Feed 能够被 9.0.0 正常解析或完整导入。

## 8. 测试结论

### 8.1 总体测试结果

FAIL

### 8.2 测试结论

在 JDK 21 环境下，对 Dependency-Check Core 9.0.0
开展了 NVD API 连通性及漏洞数据库更新测试。

多轮 Core NVD 数据更新测试均出现 HTTP 403 异常，
未能完成预期的漏洞数据更新流程。

本地能够生成 H2 数据库文件，但尚未验证漏洞数据
的完整解析、写入及查询能力。

### 8.3 测试限制

本次测试尚未确定 HTTP 403 的具体根因，
不能据此认定 Core 9.0.0 与当前 NVD 数据格式不兼容。

Data Feed 的维护情况及读取兼容性尚未完成验证。

### 8.4 后续处理

根据项目版本调整要求，终止对 Dependency-Check
9.0.0 的进一步兼容性测试，保留现有测试记录、
运行日志及截图证据。

后续基于 Dependency-Check 13.1.0 正式版本，
重新开展基础环境配置及 NVD 数据更新验证。

### 8.5 测试归档状态

CLOSED — 版本变更，停止进一步测试。

## 9. 执行记录与版本变更

| 轮次 | 执行日期 | 测试环境 | 历史结果 | 证据目录 | 备注 |
| --- | --- | --- | --- | --- | --- |
| Run 01 | 待核对日志 | JDK 21 / Core 9.0.0 | FAIL | `run-01/` | 直接 API 请求及首次 Core 更新 |
| Run 02 | 2026-12-16（待核对日志） | JDK 21 / Core 9.0.0 | FAIL | `run-02/` | Core 更新复测；HTTP 403 |

| 日期 | 文档变更 | 说明 |
| --- | --- | --- |
| 2026-12-16 | 阶段归档初稿 | 根据历史测试记录整理；待核对各轮原始输出、退出码、命令与截图 |

> 归档说明：本文件不替代原始测试日志。提交 Git 前，应对 API Key、认证头、代理凭据及未经授权的实习资料进行检查与脱敏；不得覆盖既有 Run 01 / Run 02 原件。若 reports 目录被 `.gitignore` 排除，远程仓库中的相对链接可能不可用。
