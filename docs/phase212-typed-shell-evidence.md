# Phase212：类型化工程入口与寄存器壳语义

本轮修订复用原翻译器、候选回填、操作数提供者、局部观测器、类型化工程
执行后端和证据闭包。没有另一条翻译路径，也没有 GMP 函数名或种子特判。

## 实际改动

1. 正式评估可以从检查过的 API 入口请求注册工程 L2 提供者，无须先取得
   API 成功结果。提供者使用本次正式构建的实际收据；模板必须精确等于
   原入口生成器重新推导的结果。任意占位符、异项目或类型变化均拒绝。
2. 工程目录分别注册 logical_operands 和 shell_semantics。后者只支持有
   原纯寄存器、完整语句观测证明的片段，逐例检查非空实例访问及次序。
   壳关系、约束、源壳、替换及证明身份分别绑定，不把操作数摘要改名成壳证据。
   内存、原子、特权、未建模寄存器或复杂依赖不能借这条规则获得批准。
3. 壳提供者仍调用原操作数执行链。API 的已有成功操作数执行可通过原只读
   回读形成壳证据；正式独立检查也重新计算实际类型化子调用结果，不能仅
   改写索引及其哈希。缺失实例访问、排除或缺失证明保留为未验证。
4. 消费机器清单时利用原清单检查器已经核查的项目和两个构建收据，移除
   在同一消费函数中重复遍历这段依赖图。每次公开检查仍核查实时内容，
   未增加文件摘要、验证器结果或批准结论缓存。

## 尚未完成的目标

这次不是完整程序 ABI、内部对象合法性、三编译上下文精化、自然运行
映像、依赖闭包、全域输入/终止关系、独立程序审计及 L3 证明生产者的实现。
这些仍需要单独实现相应算法和独立检查器。仅注册证据类型不能消解义务。

当前 GMP 实例仍被源条件排除。预计正式 L1 继续 inconclusive，L2 未执行。
本轮预期变化是两个维度有明确的类型化提供者绑定，而非 provider-missing；
resolutionComplete=true 仅表示解析器找到提供者，不表示它实际执行或通过。
若独立调用原提供者，排除仍必须拒绝；不能修改源分支来制造本配置的覆盖。

## 分段执行

每个代码块分别执行。意外失败后停止，保留原结果；不要反复执行直到通过。

### 1. 获取新代码

```bash
git -C "$REPO" fetch origin phase212-typed-shell-evidence
```

```bash
export PHASE212_TOOLING="$(mktemp -d "$PREP_ROOT/tooling-phase212-XXXXXX")"
rmdir "$PHASE212_TOOLING"
git -C "$REPO" worktree add --detach "$PHASE212_TOOLING" origin/phase212-typed-shell-evidence
```

```bash
export PHASE212_PARENT="$(mktemp -d "$PHASE211_PARENT/phase212-XXXXXX")"
export PYTHONPATH="$PHASE212_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE212_CLI="$PHASE212_TOOLING/experiment/automate_native_project.py"
git -C "$PHASE212_TOOLING" rev-parse HEAD
printf 'PHASE212_PARENT=%s\n' "$PHASE212_PARENT"
```

### 2. 回归

```bash
python3 -m pytest -q -rs "$PHASE212_TOOLING/pytools/tests/test_phase212_typed_shell.py" "$PHASE212_TOOLING/pytools/tests/test_phase211_checked_program_evidence.py" "$PHASE212_TOOLING/pytools/tests/test_native_project_l2_entry.py" "$PHASE212_TOOLING/pytools/tests/test_native_project_evaluation.py" "$PHASE212_TOOLING/pytools/tests/test_phase210_original_assessment.py" "$PHASE212_TOOLING/pytools/tests/test_automatic_l2_effect.py" > "$PHASE212_PARENT/regression.log" 2>&1
PHASE212_STATUS=$?
printf 'regression_status=%s\n' "$PHASE212_STATUS"
tail -n 30 "$PHASE212_PARENT/regression.log"
```

应为 0。主机及 fixture 测试不能替代跨 ISA 真实语料证明。

### 3. 新版本原翻译及预检

```bash
python3 "$PHASE212_CLI" api-replay --previous-result "$PHASE208_PARENT/api-campaign/result.json" --output "$PHASE212_PARENT/task" --stop-after preflight --profile-output "$PHASE212_PARENT/preflight-profile.json" > "$PHASE212_PARENT/preflight.log" 2>&1
PHASE212_STATUS=$?
printf 'preflight_status=%s\n' "$PHASE212_STATUS"
```

预检完成而未验收按 CLI 约定返回 1。

### 4. 原正式评估

```bash
python3 "$PHASE212_CLI" api-assess --preflight "$PHASE212_PARENT/task/preflight.json" --complete-api --output "$PHASE212_PARENT/assessment" --profile-output "$PHASE212_PARENT/assessment-profile.json" > "$PHASE212_PARENT/assessment.log" 2>&1
PHASE212_STATUS=$?
printf 'assessment_status=%s\n' "$PHASE212_STATUS"
tail -n 2 "$PHASE212_PARENT/assessment.log"
```

当前仍可能返回 1、evaluationStatus=inconclusive；2 表示采集错误。
检查 request.json 中 L2.providers 含两个维度的不同提供者，readiness 中
不再缺少这两个提供者。L1 全局缺口、当前实例排除、未执行层和批准标志
应保持准确。--complete-api 不强制执行预检判定无需运行的排除实例。

### 5. 只读独立检查

```bash
python3 "$PHASE212_CLI" check --input "$PHASE212_PARENT/assessment/result.json" --profile-output "$PHASE212_PARENT/check-cached-profile.json" > "$PHASE212_PARENT/check-cached.log" 2>&1
PHASE212_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE212_STATUS"
```

```bash
python3 "$PHASE212_CLI" check --input "$PHASE212_PARENT/assessment/result.json" --verification-cache-mib 0 --profile-output "$PHASE212_PARENT/check-no-cache-profile.json" > "$PHASE212_PARENT/check-no-cache.log" 2>&1
PHASE212_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE212_STATUS"
```

```bash
cmp "$PHASE212_PARENT/check-cached.log" "$PHASE212_PARENT/check-no-cache.log"
PHASE212_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE212_STATUS"
```

三项应均为 0。比较同类操作的 wallSeconds、project.check 调用数和
fileReads，不把嵌套 inclusiveSeconds 相加。不承诺未经测量的加速比例。

## 反馈现有文件

- regression.log、preflight.log、assessment.log
- assessment/result.json
- assessment/contracts/request.json、assessment/contracts/l2-requirements.json
- assessment/evaluations/000000/evaluation-result.json
- assessment-profile.json、check-cached-profile.json、check-no-cache-profile.json
- check-cached.log、check-no-cache.log

无需重复运行旧阶段。当前配置的源排除不会通过增加测试次数消失；后续
实例覆盖需要真实存在且记录完整的配置/实例，不能以强制进入分支代替。
