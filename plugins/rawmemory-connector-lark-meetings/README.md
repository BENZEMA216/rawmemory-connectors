# rawmemory-connector-lark-meetings (`meetings.lark`)

社区维护的只读飞书视频会议与妙记连接器（Protocol v2），复用本机官方 `lark-cli` 增量同步已结束视频会议元数据、参会人快照、AI 智能纪要、待办、章节、关联文档与逐字稿，用于与 Raw Memory 本地语音（`voice`）及日历（`calendar.local`）建立跨渠道会议上下文关联。

## 隐私与安全边界

- **严格默认 `local_only`**：未经用户在 Raw Memory Workbench 显式配置插件隐私覆盖，所有同步事件均保持 `local_only`（仅本机可见，Agent 不可见）。
- **零凭据硬编码 & 纯只读**：仅调用用户本机已授权的官方 `lark-cli` 只读子命令（`vc +search`、`vc +detail`、`vc meeting get --with-participants`、`vc +recording`、`note +detail`、`note +transcript`、`minutes +detail`、`docs +fetch`）。
- **优雅降级**：若未安装 `lark-cli` 或缺少用户态登录授权，不报错崩溃、不阻塞，直接返回 `status: "not_configured"` 与授权指引。

## 首次授权（User 身份）

在终端完成官方 `lark-cli` 用户态只读域授权：

```bash
lark-cli auth login --domain vc,minutes,note,docs,calendar
lark-cli auth status --json --verify
```

## 规范化输出字段与关联锚点

每场会议对应唯一确定性 `provenance.source_id = "lark:meeting:<meeting_id>"` 与 16 位十六进制 `provenance.content_hash`（支持 3-pass 幂等与原地更新）：

- `context.meeting_id` / `context.meeting_no` / `context.calendar_event_id`
- `context.participants` / `context.participant_names` / `context.participant_ids` / `context.organizer`
- `context.note_id` / `context.note_display_type` / `context.minute_token`
- `context.doc_tokens` / `context.doc_links`
- `context.summary` / `context.todos` / `context.chapters` / `context.keywords` / `context.transcript_speakers`
- `anchors`: `meeting:<id>`、`calendar_event:<id>`、`note:<id>`、`minute:<token>`、`doc:lark:<token>`、`url:<url>`
