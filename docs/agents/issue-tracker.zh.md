# Issue tracker：GitHub

[English](issue-tracker.md) | 中文

本仓库的 issue 与规格都存放在 GitHub issues 中。所有操作使用 `gh` CLI。

## 约定

- **创建 issue**：`gh issue create --title "..." --body "..."`。多行正文使用 heredoc。
- **读取 issue**：`gh issue view <number> --json number,title,body,labels,comments`。
- **列出 issue**：`gh issue list --state open --json number,title,body,labels,comments --jq '[.[] | {number, title, body, labels: [.labels[].name], comments: [.comments[].body]}]'`，配合适当的 `--label` 与 `--state` 过滤条件。
- **把 issue 设为某个父 issue 的子 issue**：`gh issue create --parent <parent> ...`，或事后执行 `gh issue edit <parent> --add-sub-issue <child>`（`gh` 2.94+）。旧版 `gh`：`gh api --method POST repos/<owner>/<repo>/issues/<parent>/sub_issues -F sub_issue_id=<child-db-id>`（数据库 id，见下面的 **阻塞**）。如果没有子 issue 功能，就在子 issue 正文顶部写 `Part of #<parent>`。
- **阻塞**：GitHub 的**原生 issue 依赖**，这是规范且 UI 可见的表示。用 `gh issue create --blocked-by <n>,<n> ...` 或 `gh issue edit <child> --add-blocked-by <blocker>`（`gh` 2.94+）添加边。旧版 `gh`：`gh api --method POST repos/<owner>/<repo>/issues/<child>/dependencies/blocked_by -F issue_id=<blocker-db-id>`，其中 `<blocker-db-id>` 是阻塞方的数字**数据库 id**（`gh api repos/<owner>/<repo>/issues/<n> --jq .id`，_不是_ `#number` 或 `node_id`）。如果依赖功能不可用，退回到在子 issue 正文顶部写一行 `Blocked by: #<n>, #<n>`。当所有阻塞方都关闭时，工单才解除阻塞。
- **统计未关闭的阻塞方**：`gh api repos/<owner>/<repo>/issues/<n> --jq .issue_dependencies_summary.blocked_by`（只算未关闭的阻塞方；0 表示可以开始）。`gh issue view <n> --json blockedBy` 也会列出已关闭的阻塞方，因此要过滤：`--jq '[.blockedBy.nodes[] | select(.state == "OPEN")] | length'`。
- **在 issue 上评论**：`gh issue comment <number> --body "..."`
- **添加或移除标签**：`gh issue edit <number> --add-label "..."` / `--remove-label "..."`
- **关闭**：先用 `gh issue comment <number> --body "..."` 发布说明，再执行 `gh issue close <number>`。在已关闭的 issue 上，`gh issue close --comment` 会丢弃评论但仍以 0 退出。

从 `git remote -v` 推断仓库；在克隆目录内运行时，`gh` 会自动完成这一步。

只把 issue 提交到用户自己的仓库。除非用户拥有 `mattpocock/skills`（这些 skill 的来源仓库），否则不要向它提交 issue。在 fork 中，`gh` 可能默认指向上游父仓库，因此会话第一次执行 `gh issue create` 之前，先用 `gh repo view --json nameWithOwner` 检查目标仓库；如果不是用户的仓库，就向用户确认。

## 把 PR 当作分诊入口

**把 PR 当作请求入口：否。** _（如果本仓库把外部 PR 当作功能请求，就改成 `yes`；`/triage` 会读取这个开关。）_

当设为 `yes` 时，PR 与 issue 走相同的标签和状态，使用对应的 `gh pr` 命令：

- **读取 PR**：`gh pr view <number>`，然后 `gh pr view <number> --comments`（在非 TTY 环境下，`--comments` 只打印评论，不打印正文），以及用 `gh pr diff <number>` 查看差异。
- **列出用于分诊的外部 PR**：`gh api --paginate 'repos/{owner}/{repo}/pulls?state=open' --jq '.[] | select(.author_association | IN("OWNER","MEMBER","COLLABORATOR") | not) | {number, title, author: .user.login, author_association, labels: [.labels[].name]}'`。
- **评论、打标签、关闭**：`gh pr comment`、`gh pr edit --add-label`/`--remove-label`、`gh pr close`。

GitHub 的 issue 与 PR 共用一套编号空间，所以裸写的 `#42` 可能指其中任何一个：先用 `gh pr view 42` 解析，再退回到 `gh issue view 42`。

## 当 skill 说“发布到 issue tracker”时

创建一个 GitHub issue。

## 当 skill 说“获取相关工单”时

按上面的**读取 issue** 操作。

## Wayfinding 操作

供 `/wayfinder` 使用。**地图**是一个 issue，**子** issue 作为工单。

- **地图**：一个带 `wayfinder:map` 标签的 issue，正文包含 Notes / Decisions-so-far / Fog。`gh issue create --label wayfinder:map`。
- **子工单**：一个作为 GitHub 子 issue 关联到地图的 issue（见**把 issue 设为某个父 issue 的子 issue**）。如果未启用子 issue 功能，就把子 issue 加入地图正文的任务列表，并在子 issue 正文顶部写 `Part of #<map>`。标签：`wayfinder:<type>`（`research`/`prototype`/`grilling`/`task`）。一旦认领，就把工单分配给驱动的开发者。
- **阻塞**：见约定下的**阻塞**。
- **前沿查询**：列出地图未关闭的子 issue（`gh issue list --state open`，限定在地图的子 issue 或任务列表内），去掉任何有未关闭阻塞方（见**统计未关闭的阻塞方**，或 `Blocked by` 行中有未关闭 issue）或已有认领人的条目；地图顺序中第一个获胜。
- **认领**：`gh issue edit <n> --add-assignee @me`，这是会话的第一次写入。
- **解决**：`gh issue comment <n> --body "<answer>"`，然后 `gh issue close <n>`，再把一个上下文指针（要点加链接）追加到地图的 Decisions-so-far。
