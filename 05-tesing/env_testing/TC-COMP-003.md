# TC-COMP-003 · JDK 25 下的源码构建与 CLI 启动验证

| 项目 | 用例记录 |
| --- | --- |
| 被测软件 | OWASP Dependency-Check 13.1.0 Release（Core、CLI） |
| 测试类型 / 优先级 | 构建与启动兼容性 / P0 |
| 执行日期 / 执行人 | 2026-12-16 / 待填写 |
| 验收状态 | **PASS（Run 02）**。四项验收均通过，同轮六份原始记录已归档。 |

## 测试目的与基线

验证指定提交在 JDK 25 下能否由 Maven Wrapper 构建，能否生成可读取的 Core 主 JAR，以及本轮生成的 Windows CLI 能否输出版本和帮助。构建命令按计划跳过单元测试和集成测试。数据更新、数据库复用及扫描结果由后续用例验证。见[测试计划](./test-plan.md)。

| 环境项 | 本轮核对结果 |
| --- | --- |
| 系统与终端 | Windows 11 amd64，PowerShell |
| 源码目录 | `D:\实习\DependencyCheck-13.1.0` |
| 源码基线 | 标签 `v13.1.0`，提交 `0cc68ad305576088be943ce5f5c3b9cd1f4f7f9d` |
| Java / Javac | Eclipse Temurin，均为 `25.0.5.1` |
| Maven Wrapper | Apache Maven `3.10.3`，报告的 Java 版本为 `25.0.5.1`，运行时目录为 `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.10002-hotspot` |

Run 02 的源码、JDK、Wrapper 版本及构建前工作区状态见[环境日志](../../reports/compatibility/TC-COMP-003/run-02/01-environment.txt)。首次检出的记录见 [environment.txt](../../reports/compatibility/TC-COMP-003/run-01/environment.txt) 和[环境截图](../../reports/compatibility/TC-COMP-003/run-01/screenshots/01-environment.png)。

## Run 02 验收结果（2026-12-16）

| 步骤 | 实际结果 | 判定及证据 |
| --- | --- | --- |
| S01 源码构建 | Maven Wrapper 使用 JDK `25.0.5.1`。七个模块全部成功，包含 Core 和 Command Line。构建耗时 1 分 31 秒，最终输出 `BUILD SUCCESS`，退出码为 `0`。 | PASS · [环境与基线](../../reports/compatibility/TC-COMP-003/run-02/01-environment.txt) · [完整构建日志](../../reports/compatibility/TC-COMP-003/run-02/02-build.txt) |
| S02 Core 主 JAR | `dependency-check-core-13.1.0.jar` 可读取，大小为 1,065,549 字节；SHA-256 为 `94A42B59DD83628B02A1ACED4F7CF69B49E74FE0EA6EFF8E8FB42906B81436C2`。 | PASS · [产物路径、大小及哈希](../../reports/compatibility/TC-COMP-003/run-02/03-core-jar.txt) |
| S03 CLI 启动 | `--version` 输出 `dependency-check-cli version 13.1.0`，`--help` 输出用法及参数表，两次退出码均为 `0`。 | PASS · [版本输出](../../reports/compatibility/TC-COMP-003/run-02/04-cli-version.txt) · [帮助输出](../../reports/compatibility/TC-COMP-003/run-02/05-cli-help.txt) |
| S04 源码复核与归档 | 构建前后 HEAD 均指向基线提交 `0cc68ad305576088be943ce5f5c3b9cd1f4f7f9d`，两次 `git status --short` 输出均为空、退出码均为 `0`。六份日志已按轮次归档。 | PASS · [构建前状态](../../reports/compatibility/TC-COMP-003/run-02/01-environment.txt) · [构建后状态](../../reports/compatibility/TC-COMP-003/run-02/06-source-after.txt) |

## Run 01 首轮验收记录

### S01　从源码构建 Core 和 CLI

**通过标准**　在上述基线下执行全工程构建。Maven 最终显示 `BUILD SUCCESS`，Core 和 Command Line 模块均为 `SUCCESS`，进程退出码为 `0`。

**实际结果**　Reactor Summary 中七个模块均为 `SUCCESS`，总耗时 1 分 56 秒，最终输出 `BUILD SUCCESS`。现有文本保存了构建摘要，未留存完整构建日志和进程退出码。见[构建摘要](../../reports/compatibility/TC-COMP-003/run-01/core.txt)。

### S02　检查 Core 主 JAR

**通过标准**　本次构建生成 `core\target\dependency-check-core-13.1.0.jar`，文件大小大于零，且能读取并计算 SHA-256。

**实际结果**　文件大小为 1,065,549 字节。复核得到的 SHA-256 与本轮截图一致，本步通过。见[构建结果与 JAR 哈希截图](../../reports/compatibility/TC-COMP-003/run-01/screenshots/02-core.png)。

```text
94A42B59DD83628B02A1ACED4F7CF69B49E74FE0EA6EFF8E8FB42906B81436C2
```

### S03　用本轮生成的 Windows CLI 验证启动

**通过标准**　从源码目录调用 `cli\target\release\bin\dependency-check.bat`。`--version` 输出版本 `13.1.0`，`--help` 输出用法和参数列表，两条命令各自以退出码 `0` 结束。

**实际结果**　版本命令输出 `dependency-check-cli version 13.1.0`。帮助命令输出 `usage: dependency-check` 及参数说明，可见 `--format`、`--scan` 和 `--version` 等选项。两项输出均符合预期，两次调用的退出码未留存。见 [CLI 原始输出](../../reports/compatibility/TC-COMP-003/run-01/cli.txt) 和 [CLI 截图](../../reports/compatibility/TC-COMP-003/run-01/screenshots/03-cli.png)。

### S04　复核源码状态并归档证据

**通过标准**　构建后 HEAD 仍指向基线提交，`git status --short` 成功执行且没有输出。归档环境、完整构建日志与退出码、产物哈希、CLI 输出与退出码，以及最终 Git 状态，使结果能够对应到同一轮测试。

**实际结果**　整理本文时复核，HEAD 与基线一致，`git status --short` 输出为空。Run 01 已归档环境、构建摘要、产物哈希截图及 CLI 输出。首轮缺少完整构建日志、三次进程退出码和当轮 Git 命令的原始记录。见 [Run 01 证据目录](../../reports/compatibility/TC-COMP-003/run-01/)。

## 复测及日志留存

以下命令用于新一轮复测。按准备、S01 至 S04 的顺序，在**同一 PowerShell 会话**中执行。日志写入源码目录之外，方便最后核对 Git 状态。S01 的 `clean` 会清理旧的构建产物。

**准备环境**　使用新的轮次目录。先检查标签和提交是否匹配，并确认 `java`、`javac` 和 Wrapper 均使用计划的 JDK 25。若当前终端设置了 `JAVACMD`，核对它也指向该 JDK 的 `java.exe`。

```powershell
Set-Location -LiteralPath 'D:\实习\DependencyCheck-13.1.0'
$env:JAVA_HOME = 'C:\Program Files\Eclipse Adoptium\jdk-25.0.5.10002-hotspot'
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
$run = 'D:\实习\PRD-platform\reports\compatibility\TC-COMP-003\run-03'
New-Item -ItemType Directory -Path $run -ErrorAction Stop | Out-Null

& {
    Get-Date -Format o
    git describe --tags --exact-match
    git rev-parse HEAD
    git status --short
    "JAVA_HOME = $env:JAVA_HOME"
    "JAVACMD = $env:JAVACMD"
    java -version
    javac -version
    .\mvnw.cmd -v
} 2>&1 | Tee-Object -FilePath "$run\environment.txt"
```

**S01 构建**　同时保留标准输出和错误输出，并在运行下一条外部命令前记录退出码。若构建失败，保留日志，停止产物及 CLI 验证。

```powershell
.\mvnw.cmd clean install -DskipTests=true -DskipITs=true 2>&1 |
    Tee-Object -FilePath "$run\build.log"
$buildExit = $LASTEXITCODE
"Build exit code = $buildExit" | Tee-Object -FilePath "$run\build.log" -Append
```

**S02 检查产物**　记录绝对路径、字节数和完整哈希。

```powershell
$jar = Get-Item -LiteralPath '.\core\target\dependency-check-core-13.1.0.jar' -ErrorAction Stop
$hash = Get-FileHash -LiteralPath $jar.FullName -Algorithm SHA256 -ErrorAction Stop
@($jar.FullName, "Bytes = $($jar.Length)", "SHA256 = $($hash.Hash)") |
    Tee-Object -FilePath "$run\artifact.txt"
```

**S03 启动 CLI**　分别保存每条命令的输出和退出码。

```powershell
$cli = '.\cli\target\release\bin\dependency-check.bat'
& $cli --version 2>&1 | Tee-Object -FilePath "$run\cli-version.txt"
"Version exit code = $LASTEXITCODE" | Tee-Object -FilePath "$run\cli-version.txt" -Append
& $cli --help 2>&1 | Tee-Object -FilePath "$run\cli-help.txt"
"Help exit code = $LASTEXITCODE" | Tee-Object -FilePath "$run\cli-help.txt" -Append
```

**S04 复核并归档**　记录执行的命令和退出码，以便识别工作区干净时的空输出。

```powershell
& {
    'git rev-parse HEAD'
    git rev-parse HEAD
    'git status --short'
    git status --short
    "Git status exit code = $LASTEXITCODE"
} 2>&1 | Tee-Object -FilePath "$run\source-after.txt"
```

## 判定与结论

| 状态 | 判定条件 |
| --- | --- |
| PASS | 环境基线成立，S01 至 S04 全部满足通过标准，且可从同一轮证据复核。 |
| 已执行，待补证 | 已取得执行结果，部分通过条件缺少原始记录。注明缺项，保留本轮结果，单独记录复测轮次。 |
| FAIL | 在有效基线下观察到构建失败、产物缺失或不可读取、CLI 输出或退出码错误，或源码状态与预期不符。记录步骤、现象和日志。 |
| BLOCKED | 源码或 JDK 基线、依赖下载等前置条件阻止有效验证。记录阻塞原因及受影响步骤。 |
| NOT RUN | 本轮尚未开始执行。 |

**TC-COMP-003 结论：PASS（Run 02）。** 复测证据完整，四项通过条件均已满足。

**Run 01 结论：已执行，待补证。** 现有证据支持 JDK 25 环境下构建成功、Core JAR 可读取、CLI 能输出正确版本和帮助。保留首轮原始记录，便于追溯复测原因。
