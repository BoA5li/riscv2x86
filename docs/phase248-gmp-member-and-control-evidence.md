# GMP 成员声明与外层控制诊断

本阶段处理 Phase247 报告的两组剩余歧义。第一组 16 条的复合语句比较受 `referencedMemberDecl` 阻塞。成员引用现在在各自的 AST 内解析到可核验的 `FieldDecl`，并比较所属记录定义、成员名称、顺序与类型。所有其他定位、汇编标记、AST 和双向唯一检查沿用原流程。无法确定所属记录或核对其定义时保留阻塞。

对另外 10 条，离线诊断记录各对局部兼容候选的外层 C 控制证据，包括已支持的条件、分支角色和循环表达式。它单独报告匹配、多解或证据缺口。外层证据暂不用于改变配对结论。

## 复验

在实验容器的仓库根目录执行，将 `TOOLING248` 指向此版本工作树。命令复用 Phase246 保存的证据，不重新调用编译器：

```bash
REPO=$(git rev-parse --show-toplevel)
PY="${PHASE235_PYTHON:-$(command -v python3)}"
DISCOVERY="$REPO/experiment/results/phase240-gmp-6NOJ7y/discovery"
RUN246="${RUN246:-$REPO/experiment/results/phase246-gmp-F744K3}"
RUN248=$(mktemp -d "$REPO/experiment/results/phase248-gmp-XXXXXX")
STATUS248=0
"$PY" "${TOOLING248:?}/experiment/diagnose_gmp_ambiguity.py" \
  --discovery-dir "$DISCOVERY" --reconciliation "$RUN246/reconciliation.json" \
  --output "$RUN248/ambiguity-diagnostics.json" \
  > "$RUN248/diagnostics.log" 2>&1 || STATUS248=$?
printf 'status=%s result=%s\n' "$STATUS248" "$RUN248"
cat "$RUN248/diagnostics.log"
```

检查 `selectedOccurrenceCount=26`、`diagnosedOccurrenceCount=26`。退出码 0 表示完成诊断，3 表示部分缺少可用证据，2 表示整体输入检查失败。以下字段供分析：

- `recomputedMappingStatusCounts` 显示复用旧产物、使用新成员规则重新判断的配对结果。核对每条的 `phase246Blocker`、`recomputedMappingStatus` 和 `recomputedBindingIdentity`。理想情况下本次最多恢复成员相关的 16 条。
- `outerControlOccurrenceStatusCounts` 与 `outerControlPairStatusCounts` 汇总原来非双向唯一的 10 条。单个候选只剩一个局部兼容且外层匹配的选项，也仍需检查它是否被其他候选竞争。
- 详细的 `pairs[].outerControl` 保留外层帧、角色、首处差异或缺失证据。

保留 Phase246 原报告。若需生成包含新映射状态的正式对账报告，参照 Phase246 指南的命令，使用 `TOOLING248` 和新的输出目录。正式翻译资格继续由后续阶段确定。
