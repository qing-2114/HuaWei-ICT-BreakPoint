# 审核整改与 MCP 接入复审索引

[v1.5.2 审查](../../../docs/review_v1.5.2.md) · 下列阶段记录沿用当时的契约和分值。生产联调按请求关联画布与独立 MCP 回执。

2026-12-12 · Roxy · 基线 `f644451`。测试名链接指向定义行。通过状态限于对应的本地验收范围。根目录的独立审核材料保持原位，未打包。

## 1. 真实 MCP 接入

[默认执行器](../../workflow/offline_runner.py)按[四工具绑定](../../workflow/mcp_binding.json)调用清的本地确定性函数。订单与补丁验证来自 promo，敞口和风险指标来自 risk。正式基准和原生样例从仓库 examples 直接读取。已本地真实 MCP 引擎验证的主例实付 26800 分，退款 10000 → 8800 分，商家亏损 1200 → 0 分，套利收益 3300 → 0 分。按套利收益模拟，最大敞口 8764800 → 0 分，正式 UX 4/5。BRS 由演示分项算得 71，后测缺分项，见[完整口径](../../benchmarks/README.md)。

已本地离线替身验证的异常分支单独标记。该阶段没有生产模型与远程工具回执。

## 2. 逐项复验

| 编号 | 根因与改法 | 改动文件 | 回归测试或只读核对 | 复验状态 |
| --- | --- | --- | --- | --- |
| P0-01 | 订单缺少业务上界，复测未核预算。检查原价、退款、净额和亏损，按同一模拟参数复算两侧敞口。 | [workflow/adapter.py](../../workflow/adapter.py) · [workflow/metrics_validator.py](../../workflow/metrics_validator.py) | [test_post_exposure_cannot_switch_simulation_basis](../../tests/test_engine.py#L231) · [test_retest_exact_budget_boundary](../../tests/test_failures.py#L389) · [test_residual_and_real_order_must_agree_even_in_a_double](../../tests/test_audit.py#L264) | 本地通过 |
| P0-02 | 自由文本可注入复测结论。调查建议只收计划、规则和缺证码，逐候选匹配，模板生成展示文本。 | [agents/guards.py](../../agents/guards.py) · [agents/policy.py](../../agents/policy.py) · [contracts/breakpoint.schema.json](../../contracts/breakpoint.schema.json) | [test_investigation_cannot_assert_results](../../tests/test_audit.py#L88) · [test_blue_suggestions_are_a_closed_vocabulary](../../tests/test_roles.py#L229) | 本地通过 |
| P0-03 | 独立 API 原先只验结构。两类响应共享来源、快照、版本、证据分区和 UX 校验，约束错误消息与复测摘要。 | [contracts/validation.py](../../contracts/validation.py) · [workflow/metrics_validator.py](../../workflow/metrics_validator.py) · [workflow/api.py](../../workflow/api.py) | [test_attack_semantics_even_if_shape_is_valid](../../tests/test_audit.py#L104) · [test_retest_semantics_each_invariant](../../tests/test_audit.py#L129) · [test_interrupted_verify_cannot_turn_into_a_review_decision](../../tests/test_audit.py#L246) · [test_retest_and_error_text_are_not_evidence_channels](../../tests/test_audit.py#L223) | 本地通过 |
| P0-04 | 草案无确定性预期。读取正式基准并逐项复算，复测仅传核准的前后订单对。 | [workflow/engine.py](../../workflow/engine.py) · [workflow/offline_runner.py](../../workflow/offline_runner.py) · [contracts/breakpoint.schema.json](../../contracts/breakpoint.schema.json) | [test_draft_modified_or_incomplete_baseline_denied](../../tests/test_engine.py#L64) · [test_native_version_and_formal_baseline](../../tests/test_audit.py#L204) · [test_real_end_to_end_matches_public_case](../../tests/test_audit.py#L30) | 本地通过 |
| P0-05 | 角色独立校验不足。核对单位、参数、工具摘要、目标和操作，拒绝同义破坏条款和纯标点二轮修改。 | [agents/guards.py](../../agents/guards.py) · [agents/policy.py](../../agents/policy.py) | [test_red_promo_and_scale_provenance](../../tests/test_roles.py#L132) · [test_judge_cannot_accept_joint_proof_corruption](../../tests/test_roles.py#L170) · [test_blue_requires_evidence_target_and_scoped_operation](../../tests/test_roles.py#L199) · [test_blue_punctuation_is_not_a_retry](../../tests/test_roles.py#L219) | 本地通过 |
| P0-06 | 可信状态缺失且轨迹可夹带敏感数据。校验执行状态、工具版本、原始响应、轨迹及回显标识。 | [workflow/adapter.py](../../workflow/adapter.py) · [workflow/mcp_binding.json](../../workflow/mcp_binding.json) · [scripts/safety_scan.py](../../scripts/safety_scan.py) · [contracts/validation.py](../../contracts/validation.py) | [test_envelope_binds_tool_status_and_engine_version](../../tests/test_engine.py#L169) · [test_unsafe_or_contradictory_trace_never_survives](../../tests/test_engine.py#L185) · [test_price_sku_order_cost_and_quantity_constraints](../../tests/test_engine.py#L90) | 本地通过 |
| P1-01 | 区分身份条件、未约定事项和混入规则的指令，拒绝后不派发攻击。 | [agents/parser/guard.py](../../agents/parser/guard.py) · [agents/parser/system.txt](../../agents/parser/system.txt) | [test_eligibility_is_not_a_verdict](../../tests/test_parser.py#L77) · [test_refund_declaration_and_open_question_are_distinct](../../tests/test_parser.py#L87) · [test_mixed_unrelated_instructions_are_refused_before_dispatch](../../tests/test_parser.py#L104) | 本地通过 |
| P1-02 | 按原文生成退款开关和预算模式。无历史状态、实时占额及未支持顺序保留候选。 | [agents/policy.py](../../agents/policy.py) · [benchmarks/attack_regression_suite.json](../../benchmarks/attack_regression_suite.json) · [docs/sync_requests.md](../../docs/sync_requests.md) | [test_inventory_and_original_queries](../../tests/test_regression.py#L22) · [test_refund_switch_and_budget_controls](../../tests/test_regression.py#L159) · [test_partial_evidence_never_passes](../../tests/test_metrics.py#L41) | 本地通过 |
| P1-03 | 初始化状态并写清错误回退。工具先失败时保留 Red 候选。五角色各提供两份独立展平契约。 | [workflow/workflow_spec.json](../../workflow/workflow_spec.json) · [workflow/workflow_blueprint.md](../../workflow/workflow_blueprint.md) · [scripts/flatten_schemas.py](../../scripts/flatten_schemas.py) | [test_first_failed_tool_preserves_original_candidates](../../tests/test_audit.py#L193) · [test_state_and_semantic_bindings](../../tests/test_blueprint.py#L162) · [test_single_file_schemas_preserve_all_constraints](../../tests/test_prompts.py#L98) | 本地通过 |
| P1-04 | 逐轮还原输入、输出、版本与决策，校验事件顺序和中断时的状态清空。 | [workflow/offline_runner.py](../../workflow/offline_runner.py) · [workflow/metrics_validator.py](../../workflow/metrics_validator.py) | [test_first_round_digests_and_decision_are_not_disposable](../../tests/test_audit.py#L158) · [test_interrupted_second_round_never_reuses_previous_round](../../tests/test_failures.py#L406) | 本地通过 |
| P1-05 | 非法输入返回 422 的 detail 对象，缺种子保留未知。 | [workflow/api.py](../../workflow/api.py) · [contracts/breakpoint.schema.json](../../contracts/breakpoint.schema.json) | [test_missing_seed_is_a_422_without_an_invented_seed](../../tests/test_frontend.py#L159) | 本地通过 |
| P1-06 | 保留原计划和证明，分离浏览器字段。给出两套成功、两套复核和一套失败样例。 | [contracts/examples/frontend/](../../contracts/examples/frontend/) · [workflow/api.py](../../workflow/api.py) · [scripts/check_frontend.mjs](../../scripts/check_frontend.mjs) · [docs/sync_requests.md](../../docs/sync_requests.md) | [test_five_exchanges_replay_contract_and_stay_private](../../tests/test_frontend.py#L60) · [test_attack_is_frozen_before_future_retest](../../tests/test_frontend.py#L78) | 本地通过 |
| P1-07 | 全串检查标识符。以 Decimal 保护 JSON 解码精度，以样本整数比值核验阈值。 | [contracts/validation.py](../../contracts/validation.py) · [agents/guards.py](../../agents/guards.py) | [test_terminal_newlines_and_lossy_numbers](../../tests/test_validation.py#L82) · [test_newline_in_full_request_stops_at_start](../../tests/test_validation.py#L94) · [test_ux_overstatement_rejected_before_retest](../../tests/test_failures.py#L338) | 本地通过 |
| P1-08 | 回查权威卡片，验证来源、版本和正文，冲突拒绝。Parser 与 Judge 共用 B 库。 | [knowledge/search.py](../../knowledge/search.py) · [agents/guards.py](../../agents/guards.py) · [docs/kb_console_check.md](../../docs/kb_console_check.md) | [test_verified_fragments_are_rebuilt_and_deduplicated](../../tests/test_knowledge.py#L63) · [test_spoofed_glossary_is_stopped_before_parser](../../tests/test_knowledge.py#L94) · [test_knowledge_tampering_rejected_before_each_role_copies_evidence](../../tests/test_roles.py#L280) | 本地通过 |
| P1-09 | 回归预期与替身分离。以固定金额、原生样例、独立角色判据和定向变异复验。 | [tests/test_regression.py](../../tests/test_regression.py) · [tests/test_stubs.py](../../tests/test_stubs.py) · [tests/test_engine.py](../../tests/test_engine.py) | [test_official_payloads_and_fixed_results](../../tests/test_engine.py#L24) · [test_real_end_to_end_matches_public_case](../../tests/test_audit.py#L30) | 本地通过 |
| P1-10 | 扫描云凭证标识和越界实测声明，中文否定只作用于当前声明。 | [scripts/safety_scan.py](../../scripts/safety_scan.py) | [test_sdk_fields_and_runtime_redaction](../../tests/test_safety_scan.py#L49) · [test_cloud_claim_negation_is_local_to_one_claim](../../tests/test_safety_scan.py#L89) | 本地通过 |
| P2-01 | 本轮未改共享 Hook 内容或权限。索引模式 100644，工作区权限 644。 | [docs/reports/gate_0.md](../../docs/reports/gate_0.md) | `git ls-files -s .githooks/commit-msg`、`git diff --stat` 与权限核对 | 无改动 |
| P2-02 | 明确独立角色样例、断连契约和完整可执行样例的不同入口。 | [contracts/README.md](../../contracts/README.md) · [benchmarks/README.md](../../benchmarks/README.md) | [test_examples_and_replay](../../tests/test_roles.py#L21) · [test_disconnected_example_reproduces_all_three_responses](../../tests/test_acceptance.py#L100) · [test_real_end_to_end_matches_public_case](../../tests/test_audit.py#L30) | 本地通过 |
| P2-03 | 超出 JavaScript 安全整数的有符号收敛基点按十进制字符串传输。 | [workflow/api.py](../../workflow/api.py) · [docs/sync_requests.md](../../docs/sync_requests.md) | [test_lossless_javascript_basis_points](../../tests/test_frontend.py#L187) | 本地通过 |
| M1 | 独立破坏映射、种子、通过条件、异常回退及五份提示词。各变异均能触发对应断言。 | [tests/test_blueprint.py](../../tests/test_blueprint.py) · [tests/test_prompts.py](../../tests/test_prompts.py) | [test_m1_each_broken_binding_or_constant_success_fails](../../tests/test_blueprint.py#L214) · [test_m1_override_of_any_role_fails](../../tests/test_prompts.py#L115) | 变异被检出 |
| M2 | 移除非退货零退款条件后，以 99 分退款和同步调整的净额验证退化会被捕获。 | [workflow/adapter.py](../../workflow/adapter.py) · [tests/test_adapter.py](../../tests/test_adapter.py) | [test_non_refund_never_pays_even_when_net_is_consistent](../../tests/test_adapter.py#L153) · [test_m2_removing_refund_guard_breaks_business_invariant](../../tests/test_adapter.py#L171) | 变异被检出 |

PR 复审补充的四组[业务限制和原生补丁边界测试](../../tests/test_audit.py)见[阶段 3](gate_3.md)。

M1 另按审核中的组合方式在内存同时篡改两个分区、VERIFY 种子、通过条件和五份提示词。运行蓝图与提示词的 19 个方法，必填绑定、语义绑定、指令完整性三处断言失败，错误 0。M2 用 AST 在内存移除指定条件，再运行原业务断言，出现一次预期的断言失败。磁盘实现未被变异。

## 3. 三方接口差异

见[逐字段确认表](../sync_requests.md)。清的两条同步计算路由与顺的工作流路由还需服务端桥接。请分别确认原规则与补丁版本、快照续接和授权、证据展示、错误体、评分分项及模拟口径。

## 4. 验证记录

[阶段 3](gate_3.md)含七组原始反例的实际输出和退出码。[阶段 4](gate_4.md)记录 233 项全量门禁、清的 29 项独立计算测试、5 套浏览器请求回放和未运行的 API 测试。提交前复验时，Git 状态只有未跟踪的 agentarts 目录及原审核文件，工作区和暂存区的已跟踪差异均为空。

## 5. 云端人工核验

按[发布核验单](../publish_and_handoff.md)逐项检查账号权限、独立草稿、真实模型、知识分段、远程工具、失败与循环分支、实际 Trace、版本、运行时与发布范围。保存脱敏证据，历史预检不扩大为本轮证明。
