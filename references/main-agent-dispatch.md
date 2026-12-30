# 派发子 Agent 的任务 payload

主 Agent 第一次派发子 Agent 前读本文。派发顺序见 `SKILL.md` 的登记协议。

每个子 Agent 只执行**一个节点 + 一个漏洞 Skill**。`vulnerability_skill.path` 取自路由索引（`skills/<目录名>`）。

```json
{
  "role": "sub",
  "node_id": "<tree node id>",
  "subagent_id": "<xsec_subagent_dispatch 返回>",
  "page_group_id": "<xsec_subagent_dispatch 返回>",
  "browser_session_id": "<共享浏览器会话>",
  "agent": "weak-pass-check",
  "system_name": "测试系统",
  "orchestrator_subagent_reference": "references/vulnerability-subagent.md",
  "vulnerability_skill": {"id": "weak-pass-check", "path": "skills/weak-pass-check", "source_repo": "https://github.com/xsec-labs/x-sec-agent.git"},
  "activation_reason": "login_form_detected",
  "target": "https://test.example.com",
  "evidence_dir": "evidence/agents/weak-pass-check",
  "autonomy": {"level": "guided", "allowed_supplemental_probes": ["one_discovered_target_readonly_request", "small_visible_control_probe"]},
  "inputs": {"shared_findings_hint": ["<fingerprint>"], "artifacts": ["evidence/recon/site-profile.json"]},
  "deliverables": {
    "evidence_level": "ui_screenshot", "screenshot_required": true, "equivalent_evidence_allowed": true,
    "found": {
      "raw_screenshot": "reports/<系统名称>/<漏洞名称>.assets/原始截图.png",
      "annotated_screenshot": "reports/<系统名称>/<漏洞名称>.assets/证据截图.png",
      "selected_request_response": "evidence/agents/<agent>/selected-request-response.http",
      "markdown_report": "reports/<系统名称>/<漏洞名称>.md",
      "burp_raw_packets_required": true
    },
    "not_found": {
      "status_screenshot": "reports/<系统名称>/not-found/<漏洞名称>.assets/状态截图.png",
      "markdown_report": "reports/<系统名称>/not-found/<漏洞名称>.md"
    }
  },
  "constraints": [
    "page_group_id 仅用于路由归因，共享会话可见性不授予额外权限；只操作本节点需要的页面和数据；context 操作前确认共享状态影响",
    "不建树节点、不派子 Agent；不做破坏性操作或 DoS；candidate 不得写成 validated；不写入源文件区域",
    "新发现回填 attack_path_finding_add；当前 Skill 范围外的新线索写进 hypotheses 交主 Agent 决策",
    "在分配的漏洞 Skill 范围内自主决定测试路径、深度和请求数量；浏览器与抓包用 MCP 浏览器工具",
    "证据与报告口径见 references/vulnerability-subagent.md；纯 API/passive 类用原始 selected request/response（不脱敏），仅体积受限才截断并标记 truncated",
    "过程中用 attack_path_node_update(..., expectedRevision) 记录进度；单步较长时调 xsec_subagent_heartbeat；结束前用 xsec_subagent_complete(status, conclusion) 提交终态，不要用节点更新写终态"
  ]
}
```
