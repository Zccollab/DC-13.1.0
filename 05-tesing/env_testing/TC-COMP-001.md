# TC-COMP-001 — JDK 21 与 Dependency-Check Core 9.0.0 构建兼容性测试

## 1. 用例基本信息

| 项目 | 内容 |
| --- | --- |
| 测试编号 | TC-COMP-001 |
| 测试模块 | OWASP Dependency-Check Core |
| 测试类型 | 兼容性测试 / 构建验证 |
| 优先级 | P0（建议） |
| 被测版本 | 9.0.0 |
| 测试人员 | 待填写 |
| 计划日期 | 2026-12-15 |
| 实际执行日期 | 待填写 |
| 执行轮次 | Run 01 |
| 总体状态 | NOT RUN（尚未执行） |

## 2. 测试目的与范围

验证未修改的官方 Core 9.0.0 源码能否在 JDK 21 环境中完成 Maven 构建、打包并生成目标 JAR，为后续 Core 直接调用及 Spring Boot 集成提供基础依据。

本用例不验证 CLI 功能、Core 运行时功能、NVD 数据更新、漏洞扫描准确性或 Spring Boot 集成。构建时跳过测试执行，不代表官方测试套件已经通过。

参考：[官方 v9.0.0 README](https://github.com/dependency-check/DependencyCheck/blob/v9.0.0/README.md)、[Core POM](https://github.com/dependency-check/DependencyCheck/blob/v9.0.0/core/pom.xml)。官方 README 以 Java 8 为源码构建环境，本用例对 JDK 21 进行额外验证。

## 3. 测试环境与前置条件

| 环境组件 | 实际配置 |
| --- | --- |
| 测试日期 | 2026-12-15 |
| 测试时间 | 14:06:02 (UTC+8) |
| 操作系统 | Windows 11 |
| 系统架构 | amd64 |
| JDK 发行商 | Eclipse Temurin |
| JDK 版本 | 21.0.11+10-LTS |
| Java 编译器 | javac 21.0.11 |
| Maven 版本 | 3.9.7 |
| Maven Runtime | JDK 21.0.11 |
| 被测组件 | OWASP Dependency-Check Core |
| 被测版本 | 9.0.0 |
| Git Tag | v9.0.0 |
| Commit Hash | c12375ba837c2284cb75b2b50c37ab63a7d2a466 |
| Git Working Tree | Clean |
| 官方源码修改 | 未发现未提交修改 |

## 4. 测试输入、步骤及预期结果

测试输入：官方 v9.0.0 源码、JDK 21、Maven 3.9.7、原始 POM 与 Maven 配置文件。不需要外部漏洞 JAR 或 NVD 数据库。

| 步骤 | 操作 | 预期结果 | 实际结果 | 状态 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| S01 | 检查 Java、Javac、JAVA_HOME、Maven | Java/Javac 为 21.0.11；Maven 为 3.9.7 且使用 JDK 21 | 待填写 | NOT RUN | E01 |
| S02 | 检查 Git Tag、Commit Hash、源码状态及构建文件 | Tag 为 v9.0.0；两个 Hash 一致；工作树干净；文件存在 | 待填写 | NOT RUN | E01 |
| S03 | 执行 Core Maven 构建 | 构建结束，退出码为 0，显示 BUILD SUCCESS，Core 模块成功 | 待填写 | NOT RUN | E02 |
| S04 | 检查 Core JAR 与 SHA-256 | 目标 JAR 存在且可读取，成功计算 SHA-256 | 待填写 | NOT RUN | E03 |
| S05 | 检查构建后源码状态 | HEAD 未改变；工作树干净 | 待填写 | NOT RUN | E03 |

## 5. 执行命令及原始输出记录

以下命令按顺序在同一个 PowerShell 会话执行。每次重测使用新的 run 目录（例如 `run-02`），不要覆盖历史日志。

### S01–S02：环境与版本检查

```powershell
Set-Location 'D:\实习\DependencyCheck-9.0.0'
$evidence = 'D:\实习\PRD-platform\reports\compatibility\TC-COMP-001\run-01'
New-Item -ItemType Directory -Path "$evidence\screenshots" -Force | Out-Null

# 如果 mvn 无法识别，先在当前会话启用已有 Maven：
# $env:MAVEN_HOME = 'C:\Users\zhenm\.m2\wrapper\dists\apache-maven-3.9.7\744dcc12d591e1ad9413e3296c618fd8'
# $env:Path = "$env:MAVEN_HOME\bin;$env:Path"

& {
    Get-Date -Format o
    java -version
    javac -version
    "JAVA_HOME: $env:JAVA_HOME"
    mvn -version
    'Git Tag:'
    git describe --tags --exact-match
    'HEAD:'
    git rev-parse HEAD
    'Tag commit:'
    git rev-parse 'v9.0.0^{commit}'
    'Working tree:'
    git status --short
    foreach ($file in @('pom.xml', 'settings.xml', 'core/pom.xml')) {
        "${file}: $(Test-Path $file -PathType Leaf)"
    }
} 2>&1 | Tee-Object -FilePath "$evidence\environment.txt"
```

实际输出摘要（只粘贴真实输出）：

```text
待执行后填写
```

截图 E01：Java/Maven 版本、Git Tag 与 Commit Hash。截图保存后在第 6 节取消对应 Markdown 注释。

### S03：执行 Core 构建

确认上述前置条件均满足后再执行。

```powershell
$start = Get-Date
mvn -s settings.xml -pl core -am clean install -DskipTests=true -DskipITs=true 2>&1 |
    Tee-Object -FilePath "$evidence\build.log"
$buildExitCode = $LASTEXITCODE
$end = Get-Date
"Build exit code: $buildExitCode"
```

实际输出摘要（保留 Reactor Summary、BUILD SUCCESS / BUILD FAILURE 及关键错误）：

```text
待执行后填写
```

| 指标 | 实测结果 |
| --- | --- |
| 开始时间 | 待填写 |
| 结束时间 | 待填写 |
| 构建耗时 | 待填写 |
| Maven 退出码 | 待填写 |
| Core 模块构建状态 | 待填写 |
| 关键 WARN / ERROR | 待填写（如无则注明） |

截图 E02：Maven 最终 Reactor Summary、构建状态和退出码。

### S04–S05：产物与源码检查

```powershell
& {
    "Start: $($start.ToString('o'))"
    "End: $($end.ToString('o'))"
    "Duration: $($end - $start)"
    "Build exit code: $buildExitCode"
    $jar = '.\core\target\dependency-check-core-9.0.0.jar'
    "JAR exists: $(Test-Path $jar -PathType Leaf)"
    if (Test-Path $jar -PathType Leaf) {
        Get-Item $jar | Select-Object Name, Length, LastWriteTime | Format-List
        Get-FileHash $jar -Algorithm SHA256 | Format-List
    }
    'HEAD after build:'
    git rev-parse HEAD
    'Working tree after build:'
    git status --short
} 2>&1 | Tee-Object -FilePath "$evidence\build-result.txt"
```

实际输出摘要：

```text
待执行后填写
```

截图 E03：JAR 存在、SHA-256 与构建后 Git 状态。若构建未通过，产物检查只能记录现象，不得据此单独判定通过。

## 6. 测试证据及截图

本文档存放于 `PRD-platform/docs/05-testing/TC-COMP-001.md`。以下相对路径以该位置为准。

| 证据编号 | 原始文件 | 截图文件名 |
| --- | --- | --- |
| E01 | [environment.txt](../../reports/compatibility/TC-COMP-001/run-01/environment.txt) | 01-environment.png |
| E02 | [build.log](../../reports/compatibility/TC-COMP-001/run-01/build.log) | 02-build-result.png |
| E03 | [build-result.txt](../../reports/compatibility/TC-COMP-001/run-01/build-result.txt) | 03-jar-verification.png |

截图尚未采集。保存对应 PNG 后，删除下列各行首尾的 HTML 注释符以显示图片。

<!-- ![E01 - Java、Maven 与 Git 环境](../../reports/compatibility/TC-COMP-001/run-01/screenshots/01-environment.png) -->

<!-- ![E02 - Maven 构建结果](../../reports/compatibility/TC-COMP-001/run-01/screenshots/02-build-result.png) -->

<!-- ![E03 - Core JAR 与源码状态验证](../../reports/compatibility/TC-COMP-001/run-01/screenshots/03-jar-verification.png) -->

## 7. 异常与缺陷记录

| 问题编号 | 对应步骤 | 错误信息 / 现象 | 原因及影响 | 处理状态 |
| --- | --- | --- | --- | --- |
| 待填写 | — | — | — | — |

若构建失败，保留原始日志、首个有效错误及失败截图；区分网络、Maven 插件、测试代码编译和 Java 版本问题。必要时在相同 Maven 与源码版本下使用 JDK 8 对照测试，并单独保存证据。不擅自修改官方 POM 或源码。

## 8. 判定标准与测试结论

- **PASS**：环境与源码基线符合要求；构建退出码为 0；Maven 显示 BUILD SUCCESS；目标 Core JAR 生成；源码状态符合约束。
- **FAIL**：满足前置条件并执行测试后，未达到预期；是否由 JDK 21 导致须进一步分析，不能仅凭构建失败归因。
- **BLOCKED**：因网络、依赖不可用、环境未配置等阻塞条件无法完成有效测试。
- **NOT RUN**：尚未执行。

**本轮结果：** NOT RUN

**实际结论：** 待执行后填写。

**限制：** 即使本用例通过，也仅证明本轮环境下的源码构建和打包能力，尚不能证明 Core 运行时、NVD 更新或 Spring Boot 集成兼容性。

**下一步：** 构建通过后，进行 TC-COMP-002（Core 直接调用及运行时兼容性测试）；若未通过，先分析问题或进行 JDK 8 对照测试。

## 9. 执行记录与版本变更

| 轮次 | 日期 | 测试环境 | 结果 | 证据目录 | 备注 |
| --- | --- | --- | --- | --- | --- |
| Run 01 | 待填写 | JDK 21 / Maven 3.9.7（计划） | NOT RUN | `run-01/` | 首轮测试 |

> 本地保存原始截图和日志；当前公开 GitHub 仓库不得上传未经授权的实习资料。若 `reports/` 已加入 `.gitignore`，本地 Markdown 仍可显示图片，但 GitHub 上的证据链接不会自动可用。
