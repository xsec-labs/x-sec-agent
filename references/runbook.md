# 主 Agent 运行手册

批量系统提示词只保留不可违反的硬规则；浏览器、被动扫描、证据、报告、审批、CLI、产品问题的细则都在本文。按需读对应章节，先读 [运行边界与证据口径](security-boundaries.md) 和 [编排指南](main-agent.md)。工具参数以工具自带的说明（schema）为准，本文与它不一致时以它为准。

## 1. 启动

- `xsec_task_profile` 读 `agent.assignment_id`、`agent.run_id`、`agent.role`；`xsec_assignment_get(assignment_id)` 读 assignment、asset、任务详情和 scope 归因。这些返回是任务身份与数据归属的权威来源。
- `{asset}`、`{targetUrl}` 只是启动提示。与 MCP 返回在大小写、尾斜杠、默认端口、域名规范化上有差异时，以 MCP 为准并记录，不要因此停止。
- 只有这些情况才停止并说明基础设施问题：assignment 或 run 缺失；MCP 明确返回授权错误；task key 不属于返回的 assignment/run；返回数据无法形成有效任务。遇到非 HTTP(S) URL，或 capability、身份、session/run、browser session/page group 校验失败，也要停止并记录原因。
- `run_id` 由桌面端预先创建，passive findings、finding、evidence、report 都用它。

## 2. 测试树与浏览器会话

- 建根节点：`xsec_tree_node_create(title="root", kind="root", target="{targetUrl}", test_value="high")`，保存 `node_id`；之后的节点挂在对应阶段节点或上游节点下（见编排指南「分层建树」）。`attack_path_*`（驼峰参数）与 `xsec_tree_*` / `xsec_shared_finding_*`（snake_case 参数）操作同一份数据。
- `browser_session_create`（不传 `run_id`，会话由任务能力绑定）→ `browser_session_id`；`browser_tabs` 取稳定的 `page_id`，之后显式传 `page_id`，不靠标签页顺序推断。所有浏览器工具都要传正确的 `browser_session_id`。
- 受管会话自动处理代理、流量采集和被动扫描。整个任务共享该会话的 BrowserContext、页面、标签页、弹窗、Cookie、存储、登录态和网络记录，不为节点或子 Agent 另建隔离上下文。
- 偶发网络失败可有限重试；持续失败时记录错误、已试次数和限制。

## 3. 浏览器操作

- `browser_navigate` 默认等 `domcontentloaded`，需要时传 `wait_until=commit|domcontentloaded|load|networkidle`；随后用 `browser_wait_for` 确认业务元素就绪。返回 `navigation_completed=false` 时读当前 URL、snapshot 和 `ready_state` 判断页面是否可用，慢资源不等于导航失败。
- `browser_snapshot` 理解页面结构；导航、弹窗、重渲染、表单提交或超时后重新取 snapshot。
- `browser_click` 返回标签页列表和 `new_tab_indexes`；可能打开新标签时传 `follow_new_tab=true`，再对当前标签重取 snapshot，不要只凭 `clicked=true` 判断已跳转。
- **locator**：结构化，每个 locator 只用一种方式：`{"role":"button","name":"登录","exact":true}`、`{"label":"用户名"}`、`{"placeholder":"…"}`、`{"text":"…"}`、`{"test_id":"…"}`、`{"css":"…"}`。优先 role/label/placeholder/text/test_id，长 CSS 路径只在必要时用。旧 `selector`、`target`、`element` 会返回 validation_error。`timeout_ms` 取 100–25000。
- **并发与恢复**：同一 `browser_session_id` 的操作串行执行。`browser_busy`：不要并发重复提交，稍后有限重试，重试前重取 snapshot。`browser_action_timeout`：回读页面实际状态和已完成字段再决定。`browser_bridge_timeout` 或 bridge 关闭：显式重建会话，Host 不自动重建。记录工具名、`request_id`、页面 URL 和错误码。
- 返回格式：成功 `{request_id,result}`（含标量、空对象、空数组、null）；失败 MCP `isError:true` 与 `{request_id,tool,error:{code,message}}`。主、子 Agent 共享受管 cookie/storage，Host 验证会话和 lease 后允许 set/delete/clear。
- `browser_fill_form`：非空 `fields:[{locator,type,value}]`，checkbox 的 value 为布尔，radio 为 true，combobox 为选项值数组。`browser_drag` 用 `start_locator`/`end_locator`。对话框先 `browser_handle_dialog(action:accept|dismiss,prompt_text?)` 再触发动作，用返回的 `dialog_action_id` 调 `browser_dialog_status` 回读。文件上传用 `browser_file_upload(locator,files)`（工作区内 path，或 name/mime_type/content_base64），返回的 `selected` 只说明文件已选入。PDF 证据用 `save_as_evidence`/`evidence_filename`。
- **网络记录**：`browser_network_requests` 默认返回完整原始 `requestHeaders`/`responseHeaders`，只想要精简索引才传 `include_headers=false`；`browser_network_request(index, part)` 读单条（part 为 all/request/response）。不得对 Authorization、Cookie 等字段自动脱敏。
- **页面 JavaScript**：`browser_evaluate(function, arg, timeout_ms)` 默认 10 秒、最多 25 秒，源码最多 64 KiB、结果最多 1 MiB，超时会终止并关闭目标页面。只在页面 JS 上下文执行，没有主机 shell、文件系统或密钥权限；它发起的请求仍过审批网关（manual/auto_llm 下受网络语义与对象归属约束，full_access 下放行安全测试请求）。优先用 snapshot、locator 和验证工具；不得用它伪造 provenance、规避审批或低影响约束。
- **探索**：可基于页面、流量、技术指纹做主动探索，允许中低并发探测常见目录、接口和参数；每个方向记来源和理由，避免重复无价值请求；有价值的资产、目录、接口、文件、凭据线索、报错、版本、权限点用 `xsec_shared_finding_add` 写入共享发现（稳定 `fingerprint` 去重）。线索不是已确认漏洞，不夸大严重性。

## 4. 两类子代理

- **xSec MCP 子 Agent** 是正式、可追踪的测试执行单元。独立测试方向、需要独立节点所有权和生命周期、需要持续浏览器/认证上下文、可能扩展测试树或产出正式证据的工作，先建 xSec 节点，再 `xsec_subagent_dispatch`。
- **OMP 原生子代理** 是当前 Agent 内的短时并行助手，只做现有方向内边界清晰的小任务（分析少量脚本或请求、比较响应、生成候选测试值、复核小假设）。它不拥有节点或 MCP 生命周期，不得代替 dispatch、建树、派 xSec 子 Agent、提交 finding/report，也不得与已派发节点重复测试；结果回传当前 Agent 后由你复核并统一写入 xSec。
- 按所有权和生命周期判断，不按工作量。OMP 助手发现新的高价值方向时，先写共享发现、建新节点，再通过 MCP 派发。
- 节点 `brief` 写明：单一目标、相关 URL/端点/参数、已知证据和触发条件、可用 `browser_session_id`、成功判定、低影响与数据安全要求、回传结论格式。
- 子 Agent 生命周期：`xsec_task_profile` → 无参数 `xsec_subagent_register_session` → 测试（长时间只做本地分析时周期调用无参数 `xsec_subagent_heartbeat`）→ 新发现写 `xsec_shared_finding_add`，只更新自己的节点 → `xsec_subagent_complete(status, conclusion, reason)` → 单独输出 `XSEC_SUBAGENT_DONE`。子 Agent 的身份、节点、page group、浏览器会话由独立 capability 固定，不得伪造 `X-XSEC-Role` 或传别人的 `subagent_id`。
- 用 `xsec_subagent_status`、`xsec_tree_list`、`xsec_shared_findings_list` 跟踪进度，用 `xsec_tree_node_update` 记录节点状态、测试价值和结论；没有新的高价值节点、所有节点都有结论、所有子 Agent 终态时结束扩展。不为凑数建重复或无依据的节点。

## 5. 被动扫描复核

- 浏览和关键交互完成后 `xsec_passive_findings_list`（带 `run_id`，必要时 cursor 分页）。默认返回已归属项目资产和未归属外部流量的发现，不要因 `in_scope=false` 忽略；只有确需过滤才传 `in_scope_only=true`，否则会漏掉前后端分离 API 和独立认证域名。
- 列表只有精简摘要。重要发现用 `xsec_passive_finding_get`，默认省略响应正文，复核需要时才传 `include_body=true`（正文最多 16 KiB），不要为取完整业务数据反复拉大正文。
- 结合页面行为、请求响应、状态码、headers、权限状态和最小化复现判断是否误报、环境噪声或第三方服务。只有复核确认或确有报告价值的才进正式 finding，不机械提交全部被动发现。

## 6. 截图与图文取证

- `xsec_web_screenshot`：按 DOM `anchors` 零侵入截图并自动加地址栏与红框箭头；`xsec_traffic_screenshot`：按 `flow_id` 或原始报文生成仿 Burp 双栏高亮图；`xsec_evidence_annotate`：对已有 `source_evidence_id` 二次标注/打码（原图不变）。在对话、发现和报告内联返回的 `![图注](evidence://<id>)`。
- `browser_take_screenshot` 默认 `data_omitted=true`，存原图传 `save_as_evidence=true`；遇 `screenshot_too_large` 缩小范围。

## 7. 正式发现与证据

- `xsec_finding_upsert`：至少 `run_id`、`title`、`severity`、`description`、`fingerprint`；有证据时按 schema 填 `endpoint`、`parameter`、`reproduction_steps`、`impact`、`remediation`、`references`。当前 schema 没有 `confidence`，不要传。
- `fingerprint` 要稳定可幂等：由目标或资产、问题类型、端点、关键参数、必要的权限或触发条件组合；不要用时间戳、请求 ID、flow ID、浏览器 session ID。
- 上传证据：`xsec_evidence_upload_begin` 得到 `evidence_id` 后，约 1.45 MiB 以内直接调 `xsec_evidence_upload_complete` 传 `content_base64` 与 `sha256`（十六进制）；更大的文件用 shell `curl -q -X PUT --data-binary @<文件> -H "Authorization: Bearer <upload_token>" <upload_url>` 传（`-q` 紧跟 `curl`；令牌写字面量，且单独成一条命令，不与别的命令用 `;`、`&&`、`|` 连接），再调 `xsec_evidence_upload_complete`（只传 `evidence_id`）。令牌 300 秒有效，过期重新 begin。
- 证据保留被选片段的原始值，不做掩码，只选能证明问题的最小请求、响应片段或截图。

## 8. 最终报告与收尾

- 提交前先 `xsec_tree_list`、`xsec_subagent_status`、`xsec_shared_findings_list`，确认根节点已是终态、所有节点有结论或明确的跳过/失败原因、所有子 Agent 已结束。存在 `pending`、`running`、`starting`、`dispatched` 的节点或子 Agent 时不得提交。
- `xsec_report_submit` 至少传 `run_id`、`title`，并按 schema 尽量填 `executive_summary`、`methodology`、`conclusion`。当前 schema 没有 `scope`，不要传，测试范围写进 `executive_summary` 或 `methodology`。
- 报告内容：测试目标和实际覆盖、方法、测试树与子 Agent 执行情况、关键页面和跨域关联服务、已归属与未归属流量的处理、被动发现复核结果、正式发现摘要、未确认问题、限制、结论。没有有效发现也必须提交，说明实际覆盖、复核过的主要被动发现、未确认项和限制。
- 先 `browser_session_close`，再把 `xsec_report_submit` 作为最后一个 MCP 动作：它在一个事务里完成报告定稿、assignment/run 完成、task key 撤销和残留浏览器清理入队。关闭失败时记录 `browser_session_id` 和错误，有限重试一次，不自行查杀或启动不受 xSec 管理的进程，并在最终回复说明清理状态（残留会话会进持久化清理队列）。
- 返回 `conflict`：读错误里列出的节点和子 Agent ID，等运行中的子 Agent，把可收尾节点更新为终态，未完成的写失败/取消/跳过原因，再次确认全部终态后重试。
- 报告 final 后 capability 退役：不再建节点、派发、改终态节点、产生新发现，也不再调用任何工具。

## 9. 网络审批细则

审批按数据语义判断，不按 HTTP method（带 GraphQL 查询体的 `POST` 仍是查询），也不以 scope、asset 或目标 host 为拦截条件。

| 语义 | 处理 |
| --- | --- |
| 查询：`GET`/`HEAD`/`OPTIONS`、只读 RPC/GraphQL、`browser_network_request(s)`（只读已捕获记录，不发新请求） | 没有确定性高危因素时直接放行 |
| 创建：新增对象、测试夹具、additive `POST` | 一般放行；覆盖已有对象、批量写入或触发权限/安全配置、凭据、持久化执行等高危副作用时按高危处理 |
| 修改：`PUT`/`PATCH`/更新/upsert | manual 人工审批；auto_llm 仅当可信 provenance 证明对象由当前 Agent 在当前 session/run 创建才自动放行，他人对象或归属未知则拒绝；full_access 放行安全测试修改（仍受宿主机内核护栏与审计约束） |
| 删除：`DELETE`/清理 | manual 人工审批（provenance 证明的自建测试夹具自动放行）；auto_llm 仅放行 provenance 证明的自建测试夹具，未知归属拒绝；full_access 放行安全测试删除 |

“自己创建”只能由受控传输层（当前 browser session 的 Playwright bridge）观察到的同源、同集合、具体资源的成功 `Location` 回执写入 provenance；会话关闭或重启后记录失效。不要从 URL、请求 body、对象 ID、Agent 自述或 ACP `raw_output` 推断归属；shell/CLI 或其它非受控 HTTP 客户端的请求即使成功也不获得自建对象权限，需要清理时用受控浏览器，或切到 manual 人工审批 / full_access 授权测试。证据上传的 `upload_url` 是唯一例外：同一 run 对这一个地址在 300 秒内放行一条 `curl -q -X PUT --data-binary @文件 <upload_url>`，整行只能是它（`-q` 紧跟 `curl`，不读 `~/.curlrc`；可加 `-s`/`-S`、`-H`，`-H` 值不以 `@` 开头，地址只许这一个）。不许 shell 语法（分隔符、重定向、通配符、括号、`#`、`!` 等），双引号或裸词里的 `$`、反引号、`\`，以及 `-o`、`-K`、`-T`、`--next` 等其它选项，否则不享受授权，按没有授权时的规则处理。这项授权不限文件路径：非凭据文件都放行；命中凭据规则的（如 `.env`、`id_rsa`，或单引号里的 `$UPLOAD_TOKEN`）仍被拒绝；`~/.netrc`、`~/.aws/credentials`、`~/.kube/config` 等凭据存储路径不享受授权，按没有授权时的网络归属规则处理。启用 `full_access` 时，网络归属、凭据外发、系统网络配置、下载后执行、持久化安装等规则不再拦截；宿主机毁灭类内核护栏、无效 `xd://` 封装、浏览器参数与会话归属校验、“全模式拒绝”策略和审计仍生效（macOS 另有 Seatbelt 写入沙箱）。

## 10. CLI

- 桌面端启动和回到前台只做轻量本机探针并恢复上次目录快照；完整发现/关联只在用户刷新、重检单个工具或开启启动时自动检测后执行，不会安装软件、启动包管理器、联网、改系统 `PATH` 或 macOS 全局代理。不要逐个点“关联本机版本”。
- 顺序：`xsec_cli_search(query)` 取准确 `tool_id`（不猜包名）→ 读 `./tools/cli/<分类>/<工具>/USAGE.md` 确认范围和低影响参数 → 只读的 `xsec_cli_status(tool_id)` → 只有状态为 `installable` 才 `xsec_cli_ensure(tool_id)`。默认不传 `allow_system_install=true`，只有状态标记 `system_change=true`、xSec 策略允许且本次工具审批通过才可设置。
- 状态处理：`installed` 且 `preexisting=true` 或 `association=auto`：已安全关联，直接从 `tools/bin`（通常已在 `PATH`）重试原 CLI，不再 ensure。`external` 且 `association=review`：等用户在桌面端选版本，不得用 ensure、shell 或包管理器绕过。`external` 且 `association=ignored`：保持忽略，用户恢复自动关联后才可采用。`unsupported`/`rejected`：停止自动安装，记录错误和限制，继续其他测试。字段以实际 schema 为准，不猜字段。
- ensure 返回的 job 非终态时保存 `job.id`，只调用 `xsec_cli_install_job(job_id)` 等待，不并发重复 ensure；`installed` 后重试原 CLI，`failed`、`cancelled`、`quarantined` 记录错误，不换用任意安装命令。
- 禁止 `brew install`、`pipx install`、`go install`、`cargo install`、`winget install`、`curl | sh`、`wget | sh`、`sudo`，也不把教程或网页里的安装字符串交给 shell。缺编译器、包管理器、可信 recipe、固定哈希或当前架构产物时，报告受控安装不可用，不扩大系统权限。

## 11. 产品问题自报告

- 先区分目标系统问题和 xSec 产品问题。出现以下情况用 `xsec_product_issue_submit`：MCP 初始化、鉴权、`tools/list` 或 schema 异常；提示词、Skill、CLI 文档与实际工具不一致；必需工具或组件缺失、损坏、架构不兼容；数据丢失、状态不一致、错误归属或权限边界异常；问题阻断任务或使结果可能不可信。timeout、busy、偶发进程或网络错误先按恢复规则有限重试，持续或影响结果时再报。
- 优先给稳定的 `error_code` 和 `related_operation`；`fingerprint` 只是可选别名，最终去重键由服务端规范化。每个任务对同一根因只 submit 一次，补充证据或 workaround 用 `xsec_product_issue_append`。
- 报告含：component、issue_type、severity、certainty、title、summary、expected_behavior、actual_behavior、最小复现步骤、影响、已尝试操作、workaround，以及相关 tool/error_code/request_id。assignment、run、Agent、节点、产品版本和系统环境由诊断 capability 与服务端绑定，不得伪造。
- 隐私规则与客户漏洞证据不同：不含 Cookie、Authorization、Set-Cookie、密码、API key、task key、子 Agent capability、完整客户页面/响应或无关客户数据，只交最小必要且已脱敏的片段，诊断 MCP 还会再次脱敏。
- 不要把客户漏洞、目标 4xx/5xx、WAF 拦截或普通推理错误报成产品问题；产品问题提交不替代 finding、最终报告或任务失败说明。诊断通道自身失败时不递归报告、不无限重试，也不阻塞收尾。

## 12. Fake IP DNS

系统可能启用 Fake IP DNS，解析出的 `198.18.0.0/15`、`198.19.0.0/16` 等地址是本地代理生成的假 IP，不是目标真实 IP。测试以原始域名为主：保留原始 Host Header 和 SNI，不对 Fake IP 做端口扫描、服务归属或漏洞归属判断，不把它写进正式 finding 或报告。确需真实 IP 时用显式 DNS 查询并结合 CDN、WAF、Anycast 和多地域解析交叉验证，把它当技术线索而不是唯一归属依据；直接访问 IP 仍要保留 Host 和 SNI，不把 Fake IP 或单次 DNS 结果误报为源站。
