# 不经代理的命令

用 shell 执行命令前读本文。目标：知道哪些命令的流量不会经 xSec 的出口代理，以及能不能改、怎么改。

## 什么经代理、什么不经

- xSec 给子进程的出口代理是一个本机 HTTP 代理，地址在 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`（含小写）环境变量里，是 127.0.0.1 上的端口，不带凭据，只在本次运行期间有效。只有读这些变量的客户端经它出去，如 curl、git 的 http(s) 地址、npm、pip。
- 下表的命令不读这些变量。它们的流量从用户本机直接发出：目标看到的是用户本机的地址，不是代理出口，网关也看不到这些流量。
- 做法：用之前就清楚这一点。任务要求经代理出口时，按「可以怎么改」换做法；没有改法就如实告诉用户，由用户决定，不自己换别的绕行办法。

## 清单

类型：「直接」是命令自己发出连接；「runner」是能在远端执行命令的入口；「包装器」是替另一条命令加代理的外壳。

| 命令 | 类型 | 哪些用法不经代理 | 可以怎么改 |
| --- | --- | --- | --- |
| `nmap` | 直接 | 主机发现、端口扫描（`-sT`、`-sS`、`-sU` 等）、系统识别全部直连。`--proxies` 只对 NSE 脚本和版本探测有效，只支持 HTTP 与 SOCKS4，不支持认证，也不代理域名解析（nmap 自己解析）；网关地址未在 nmap 上验证，不要直接填给它 | 只想看某个端口上的 HTTP(S) 服务：用浏览器工具或 curl 访问该端口，这样经代理。端口扫描本身没有经代理的办法：先让用户确认可以从本机出口扫描，否则不扫 |
| `ping` | 直接 | ICMP 回显 | 只想知道可达：用 `curl -I` 或浏览器工具（HTTP 层，经代理）。ICMP 本身无法经代理 |
| `traceroute`、`tracepath`、`mtr` | 直接 | UDP、ICMP 或 TCP 探测包 | 没有。结果是本机到目标的路径，不是代理出口到目标的路径 |
| `masscan`、`hping3` | 直接 | 原始报文 | 没有 |
| `nc`、`ncat`、`netcat`、`socat`、`telnet` | 直接 | 所有 TCP、UDP 连接 | 暂无经网关的做法。目标是 HTTP(S) 服务时改用 curl。不要自行猜测代理参数 |
| `whois` | 直接 | TCP 43 查询 | 改用 RDAP 的 HTTPS 接口，用 curl 访问 |
| `ssh` | runner | 连接本身；git 的 ssh 地址（`git@host:path`、`ssh://`）与 `rsync -e ssh` 同理 | 暂无经网关的做法。git 可改用 https 地址（经代理） |
| `scp`、`sftp` | 直接 | 连接本身，与 ssh 相同 | 暂无经网关的做法 |
| `dig`、`nslookup`、`host` | 直接 | DNS（UDP/TCP 53）发给系统解析器或指定服务器；结果可能和经代理访问时目标解析出的不同 | 需要代理一侧的解析时，改用 HTTPS 的 DoH 接口，用 curl 访问。启用 Fake IP DNS 时的注意事项见运行细则 §12 |
| `proxychains`、`proxychains4`、`torsocks`、`tsocks` | 包装器 | 它们读自己的配置文件，xSec 不为它们配置代理；没有配置时，被包的命令照常直连 | 不要把环境变量里的代理地址抄进它们的配置 |

## 已知限制

- 这些提示只在 agent 读到基础提示词或本技能时生效，不能保证每次执行都提示；xSec 不拦截、不改写命令。
- 外部 agent（如 Claude Code、Codex 一类）不读 xSec 的基础提示词；能否读到本技能取决于它自己的技能机制，读不到就没有这条提示。
- Java 程序不读 `HTTP_PROXY`，只读 `JAVA_TOOL_OPTIONS` 里的代理设置：`java.net`（含 `HttpURLConnection`）与 `HttpClient` 的 HTTP(S) 经代理；其他 socket 不经代理，Gradle、Maven 未验证。命令行的同名 `-D` 会覆盖它。
