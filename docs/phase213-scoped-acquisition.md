# Phase213：保留严格门控，接通原 L2 受控采集

## 改动及边界

- 修正 L1 差异优先级：有限执行出现差异时为 failed，不能被缺失程序证明覆盖为 inconclusive。
- 原正式验证仍在第一个非 verified 层停止。新增独立的 scopedL2Acquisition，
  仅在真实 L0 verified、L1 inconclusive 且过程观察匹配、已注册原类型化入口时，
  调用原 requirement-driven 聚合器和原操作数/纯寄存器壳提供者。
  每个提供者仍检查其全部原入口/实例/观测前提；其拒绝结果也完整记录。
  不调用任意命令提供者，不伪造正式 L1/L2 层通过，不修改源分支。
- 正式及补充 L2 共用原执行模板、物化、提供者证据闭包和只读独立回读。
  检查绑定原 evaluationIdentity、requestIdentity、每个尝试和实际翻译上下文。
- 同一公开入口检查中，操作数和壳模板只共同推导一次入口合同，再逐项比较
  两个提供者；读取前后检查文件身份。跨次检查不复用文件有效性或批准结论。

本轮补足的是执行调度及差异判定错误，**没有实现完整程序 ABI、内部访问、
跨编译上下文语义证明、自然运行映像、规范指令执行覆盖或 L3 意图证明**。
因此不能宣称完整程序验收。当前源排除实例应结束于明确的提供者拒绝，
可执行实例则由原提供者实际观测并按原证据闭包判定。有限范围通过不消解程序级义务。

新的包源码改变验证器身份；必须在新目录重跑，不能直接检查旧版本收据。
下面使用旧 Phase208 结果作为重建输入选择，继续复用原翻译链。

## 分段执行

每个代码块分别执行。意外失败后停止，保留原结果；不要反复执行直到通过。

### 1. 获取新代码

```bash
git -C "$REPO" fetch origin phase213-scoped-acquisition
```

```bash
export PHASE213_TOOLING="$(mktemp -d "$PREP_ROOT/tooling-phase213-XXXXXX")"
rmdir "$PHASE213_TOOLING"
git -C "$REPO" worktree add --detach "$PHASE213_TOOLING" origin/phase213-scoped-acquisition
```

```bash
export PHASE213_PARENT="$(mktemp -d "$PHASE212_PARENT/phase213-XXXXXX")"
export PYTHONPATH="$PHASE213_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE213_CLI="$PHASE213_TOOLING/experiment/automate_native_project.py"
git -C "$PHASE213_TOOLING" rev-parse HEAD
printf 'PHASE213_PARENT=%s\n' "$PHASE213_PARENT"
```

### 2. 回归

```bash
python3 -m pytest -q -rs "$PHASE213_TOOLING/pytools/tests/test_phase213_scoped_acquisition.py" "$PHASE213_TOOLING/pytools/tests/test_phase212_typed_shell.py" "$PHASE213_TOOLING/pytools/tests/test_phase211_checked_program_evidence.py" "$PHASE213_TOOLING/pytools/tests/test_native_project_l2_entry.py" "$PHASE213_TOOLING/pytools/tests/test_native_project_evaluation.py" "$PHASE213_TOOLING/pytools/tests/test_phase210_original_assessment.py" "$PHASE213_TOOLING/pytools/tests/test_automatic_l2_effect.py" > "$PHASE213_PARENT/regression.log" 2>&1
PHASE213_STATUS=$?
printf 'regression_status=%s\n' "$PHASE213_STATUS"
tail -n 30 "$PHASE213_PARENT/regression.log"
```

应为 0。主机及 fixture 测试不能替代跨 ISA 真实语料证明。

### 3. 新版本原翻译及预检

```bash
python3 "$PHASE213_CLI" api-replay --previous-result "$PHASE208_PARENT/api-campaign/result.json" --output "$PHASE213_PARENT/task" --stop-after preflight --profile-output "$PHASE213_PARENT/preflight-profile.json" > "$PHASE213_PARENT/preflight.log" 2>&1
PHASE213_STATUS=$?
printf 'preflight_status=%s\n' "$PHASE213_STATUS"
```

预检完成而未验收按 CLI 约定返回 1。

### 4. 原正式评估

```bash
python3 "$PHASE213_CLI" api-assess --preflight "$PHASE213_PARENT/task/preflight.json" --complete-api --output "$PHASE213_PARENT/assessment" --profile-output "$PHASE213_PARENT/assessment-profile.json" > "$PHASE213_PARENT/assessment.log" 2>&1
PHASE213_STATUS=$?
printf 'assessment_status=%s\n' "$PHASE213_STATUS"
tail -n 2 "$PHASE213_PARENT/assessment.log"
```

当前实例的 assessment_status 预期仍为 1，evaluationStatus=inconclusive。
若 L0 通过且 L1 仅因未闭合证明保持 inconclusive、有限过程观察匹配，
scopedL2Acquisition 会调用原类型化提供者，逐维保留结果。
当前源排除实例必须拒绝，不应产生实例访问或 verified 覆盖；正式 L2
仍在 unexecutedRequiredLevels 中。2 表示采集/记录错误，应先停止并提供日志。
L1 出现实际差异时应为 failed，补充采集不会启动。

### 5. 只读独立检查

```bash
python3 "$PHASE213_CLI" check --input "$PHASE213_PARENT/assessment/result.json" --profile-output "$PHASE213_PARENT/check-cached-profile.json" > "$PHASE213_PARENT/check-cached.log" 2>&1
PHASE213_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE213_STATUS"
```

```bash
python3 "$PHASE213_CLI" check --input "$PHASE213_PARENT/assessment/result.json" --verification-cache-mib 0 --profile-output "$PHASE213_PARENT/check-no-cache-profile.json" > "$PHASE213_PARENT/check-no-cache.log" 2>&1
PHASE213_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE213_STATUS"
```

```bash
cmp "$PHASE213_PARENT/check-cached.log" "$PHASE213_PARENT/check-no-cache.log"
PHASE213_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE213_STATUS"
```

三项应均为 0。比较同类操作的 wallSeconds、project.check 调用数和
fileReads，不把嵌套 inclusiveSeconds 相加。不承诺未经测量的加速比例。本轮增加了受控 L2 采集及回读工作，
与旧版总时长比较时应同时列出新增工作量，不能把总时长差全部归因于模板去重。

## 反馈现有文件

- regression.log、preflight.log、assessment.log
- assessment/result.json
- assessment/contracts/request.json、assessment/contracts/l2-requirements.json
- assessment/evaluations/000000/evaluation-result.json
- assessment/evaluations/000000/scoped-l2-acquisition.json
- assessment-profile.json、check-cached-profile.json、check-no-cache-profile.json
- check-cached.log、check-no-cache.log

无需重复运行旧阶段。当前配置的源排除不会通过增加测试次数消失；后续
实例覆盖需要真实存在且记录完整的配置/实例，不能以强制进入分支代替。
