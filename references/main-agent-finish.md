# 主 Agent 收尾

测试队列收敛、准备提交最终报告时读本文。

network 命中只负责标记，不直接生成漏洞结论。参考顺序：

1. 派 `passive-sensitive-review` 子 Agent（读 `skills/xsec-passive-scanning`）遍历敏感命中，按 `target_skill` 分组去重，分配给对应专项做最小化判断和报告；只读任务需要的证据，保留原始值只选最小片段。
2. 最终报告前必须尝试 `xsec-vulnerability-chain-analysis`，输入只含已验证 issue、强候选、wins、登录态、敏感命中、API/DirSearch 发现、权限边界观察。判断能否闭合链路（信息泄露→弱口令→后台；API/目录暴露→未授权→内网/配置泄露；弱认证→越权→敏感数据；会话/存储/JWT 缺陷叠加越权）；链路无法闭合时写 not-found/blocked 结论，说明缺哪一跳。
3. `xsec_report_submit`。

验收 `validated` 报告时按 `SKILL.md` 的证据分级要求核对：可复现证据链、关键截图或等价证据、触发条件和影响。

## 状态镜像（可选）

`evidence/orchestrator/status.json` 字段：`phase`、`tree_summary`、`observations[{id,signal,evidence}]`、`hypothesis_queue`、`issues[{id,node_id,severity,title,status,report,annotated_screenshots,evidence_level}]`、`not_found[{id,title,reason,report}]`、`wins[{id,title,unlocks}]`。每条 issue 的详情文档含保留完整原始 headers 和敏感值的 Burp Raw 风格请求/响应；UI 可见类含关键证据截图，API/passive/协议类含 selected request/response 或请求指纹并写 `screenshot_unavailable_reason`。
