# 贡献指南

欢迎为 BreakPoint 提交问题、文档修订和代码变更。请在提交前阅读本文件，并在 PR 中说明变更依据与验证情况。

## 分支命名

`main` 是稳定主线，禁止直接向 `main` 推送功能变更；通过 Pull Request 合并。每项工作从最新 `main` 创建独立分支，格式为：

```text
<type>/<简短主题>
```

允许的 `<type>`：

- `feat`：新功能
- `fix`：缺陷修复
- `docs`：文档
- `refactor`：不改变外部行为的重构
- `test`：测试
- `chore`：构建、依赖或维护
- `experiment`：实验性工作

示例：`feat/promo-refund-check`、`docs/contributing-guide`、`fix/coupon-stacking`。主题使用小写英文、数字和连字符；避免空格、个人姓名和含糊的 `update`、`tmp` 等名称。分支合并后及时删除。

## 提交信息

遵循 Conventional Commits：

```text
<type>(可选 scope): <简明描述>
```

常用类型：`feat`、`fix`、`docs`、`refactor`、`test`、`chore`、`build`、`ci`、`perf`、`revert`。描述使用祈使/动作表达，首字母小写，不加句号；建议不超过 72 个字符。允许中文描述。

示例：

```text
docs: add contribution guidelines
feat(mcp): add deterministic refund calculator
fix(rules): reject duplicate coupon claims
```

破坏性变更可使用 `!`，例如 `feat(api)!: revise assessment response`，并在正文说明迁移影响。较大提交请在正文补充背景、方案和关联 issue。一次提交尽量只做一件可独立理解的事，不要提交密钥、个人数据、缓存、构建产物或无关格式化改动。

仓库已提供提交信息校验钩子。首次克隆后执行：

```bash
git config core.hooksPath .githooks
```

如需临时跳过钩子（应说明原因，且不要用于规避 CI/审查），可使用 `git -c core.hooksPath=/dev/null commit ...`。钩子只是本地防呆；PR 审查仍需检查规范。

## Pull Request 流程

1. 从最新 `main` 创建符合上述约定的分支。
2. 保持提交聚焦、可审查；同步上游变更并解决冲突。
3. 推送分支并创建 PR，填写仓库提供的 PR 模板：说明动机、改动、验证、风险和关联 issue。
4. 文档/代码中的事实、数值及安全相关结论应有可追溯依据；不得把计划能力写成已实现能力。
5. 按项目已有测试和质量检查运行验证，在 PR 中记录实际命令与结果；未运行或失败项必须明确说明。
6. 处理审查意见并等待必要检查通过后再合并。默认使用 Squash merge；需要保留逐提交历史时由维护者决定。
7. 合并后删除远端工作分支。

## 文档与安全

- 保持文档与实现状态一致，并标注假设、限制和未验证事项。
- 不提交 API Key、访问令牌、真实客户/订单数据或其他机密。机密通过本地环境配置或受控密钥管理提供。
- 涉及模拟资金敞口时，明确输入参数和估算性质，不将模拟值表述为真实损失。
