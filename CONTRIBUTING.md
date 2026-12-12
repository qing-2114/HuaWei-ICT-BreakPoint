# 贡献指南

欢迎为 BreakPoint 提交问题、文档修订和代码变更。请先阅读本文件，并在 Pull Request（PR）中记录变更依据、验证情况和已知限制。

## 分支模型与命名

本项目采用**轻量 GitHub Flow**：`main` 是唯一长期稳定分支，所有工作从最新 `main` 创建短生命周期任务分支，经 PR 审查后合并回 `main`。参考 Git Flow 的“功能分支完成后合并并清理”生命周期，但当前项目不额外建立长期 `develop`、`release` 分支；如将来出现并行维护多个发布版本的实际需要，再单独调整模型。

禁止直接向 `main` 提交或推送功能变更。每个分支只承载一个可描述、可评审、可验收的任务或阶段性子任务，避免长期分支和把多个无关阶段塞进同一分支。分支从最新 `main` 创建，命名格式：

```text
<type>/<简短主题>
```

允许的分支 `<type>`：

- `feat`：新功能
- `fix`：缺陷修复
- `docs`：文档
- `refactor`：不改变外部行为的重构
- `test`：测试
- `chore`：构建、依赖或维护
- `experiment`：可丢弃或需评估的实验

主题使用小写英文、数字和连字符；避免空格、个人姓名和含糊的 `update`、`tmp` 等名称。示例：`feat/promo-refund-check`、`docs/contributing-guide`、`fix/coupon-stacking`。

创建分支前同步主线：

```bash
git fetch origin
git switch main
git pull --ff-only origin main
git switch -c feat/promo-refund-check
```

如本地 `main` 因历史操作与 `origin/main` 分叉，先确认工作区无未提交改动，再安全同步；不要在不理解差异时强制重置或覆盖他人提交。

## 提交信息规范

提交信息遵循 Conventional Commits：

```text
<type>(可选 scope)[!]: <简明描述>

[可选正文：背景、实现要点、验证情况]
[可选页脚：Refs #123 / Closes #123]
```

项目允许的提交 `<type>` 与 `.githooks/commit-msg` 校验保持一致：`feat`、`fix`、`docs`、`style`、`refactor`、`perf`、`test`、`build`、`ci`、`chore`、`revert`、`experiment`。`scope` 用于标识模块，如 `api`、`mcp`、`rules`、`ui`；不需要时可省略。`!` 表示破坏性变更，必须在正文说明影响和迁移方式。

描述应简洁、以动作表达，允许中文，不加句末标点，建议整行不超过 72 个字符。一次提交尽量只表达一个逻辑变更，不要混入无关格式化、密钥、个人数据、缓存或构建产物。

示例：

```text
docs: add branch cleanup policy
feat(mcp): add deterministic refund calculator
fix(rules): reject duplicate coupon claims
experiment(agent): compare parser prompts
feat(api)!: revise assessment response
```

大改动请在提交正文写清背景、方案、验证命令和结果；未运行的检查明确写“未运行”及原因。不要仅写 `update`、`fix bug`、`修改一下` 等无法追溯内容。

仓库提供 `commit-msg` 钩子。首次克隆后运行一次：

```bash
git config core.hooksPath .githooks
```

提交钩子只做格式防呆，不能替代 PR 审查、测试或安全检查。确需临时跳过时，必须说明原因，且不得用来规避仓库检查：

```bash
git -c core.hooksPath=/dev/null commit -m "docs: explain exceptional commit"
```

## Pull Request 流程

1. 从最新 `main` 建立符合命名规则的任务分支；分支只做一个可验收任务。
2. 以小而聚焦的提交推进工作；定期同步主线，避免长期偏离。
3. 自测完成后推送分支并创建 PR，填写 `.github/pull_request_template.md`：写明关联任务/阶段、动机、变更、验证、风险和回滚方式。
4. 文档/代码中的事实、数值及安全结论应有可追溯依据；不得把计划能力写成已实现能力。
5. 按项目已有测试和质量检查运行验证，在 PR 中记录实际命令与结果；失败或未运行项必须明确说明。
6. 处理审查意见并等待必要检查通过。默认使用 Squash merge；需保留逐提交历史时由维护者决定。
7. **只有当该分支对应的任务已完成并且 PR 已成功合并到 `main` 后，才删除该功能分支。**合并前（包括 PR 仍在审查、被关闭但未合并、任务未完成）不得删除。合并后及时删除远端和本地对应分支；不删除 `main` 或仍承载其他未完成工作的分支。

## 功能分支生命周期与清理

```text
最新 main
  → 建立一个任务分支
  → 开发与自测
  → 推送并创建 PR
  → 审查/必要检查通过
  → 合并到 main
  → 删除对应远端和本地任务分支
```

合并后先确认 PR 状态为 **Merged**，并切离待清理分支：

```bash
# 查看分支与工作区状态
git status --short --branch
git branch -vv

# 更新主线并离开待删除分支
git switch main
git pull --ff-only origin main

# 本地删除已合并的任务分支；-d 会在未合并时拒绝删除
git branch -d feat/promo-refund-check
```

如果 GitHub 未自动删除远端分支，再执行：

```bash
git push origin --delete feat/promo-refund-check
```

如果仓库启用了“PR 合并后自动删除分支”，先确认远端分支确已消失，再只删除本地分支。清理前确认准确的分支名。优先使用 `git branch -d`；由于本项目默认 Squash merge，Git 可能因提交祖先关系不连续而拒绝删除，即使改动已合并。此时先确认对应 PR 状态为 Merged，并核实该分支相对 `origin/main` 没有未合并改动（例如检查 `git diff origin/main...<branch>`），再使用 `git branch -D <branch>` 清理该已合并分支。`-D` 仅限此种已核验的 squash 合并场景，不能用于未合并或仍有工作的分支。若 PR 未合并或任务仍未完成，保留分支；若任务明确废弃，先确认该分支没有其他协作者依赖，再另行清理。

## 文档与安全

- 保持文档与实现状态一致，并标注假设、限制和未验证事项。
- 不提交 API Key、访问令牌、真实客户/订单数据或其他机密。机密通过本地环境配置或受控密钥管理提供。
- 涉及模拟资金敞口时，明确输入参数和估算性质，不将模拟值表述为真实损失。
