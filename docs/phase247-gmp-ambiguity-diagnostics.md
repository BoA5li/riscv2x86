# GMP 剩余歧义的离线诊断

Phase247 读取 Phase246 保存的原始 Clang AST、标记日志以及原生输入绑定包。诊断程序复核摘要和发现记录身份，逐对列出完整汇编标记、操作数 AST 和最近复合语句的比较结果。每个组件都明确记录匹配、不同或不可取证。缺失证据记录具体 AST 路径和原因，比较差异保留第一处字段或值差异。程序不调用编译器，不修改 Phase246 资格结论。

在实验容器的仓库根目录执行，并将 `TOOLING247` 设为 Phase247 的工作树：

```bash
REPO=$(git rev-parse --show-toplevel)
PY="${PHASE235_PYTHON:-$(command -v python3)}"
DISCOVERY="$REPO/experiment/results/phase240-gmp-6NOJ7y/discovery"
RUN246="${RUN246:-$REPO/experiment/results/phase246-gmp-F744K3}"
RUN247=$(mktemp -d "$REPO/experiment/results/phase247-gmp-XXXXXX")
STATUS247=0
"$PY" "${TOOLING247:?}/experiment/diagnose_gmp_ambiguity.py" \
  --discovery-dir "$DISCOVERY" --reconciliation "$RUN246/reconciliation.json" \
  --output "$RUN247/ambiguity-diagnostics.json" \
  > "$RUN247/diagnostics.log" 2>&1 || STATUS247=$?
printf 'status=%s result=%s\n' "$STATUS247" "$RUN247"
cat "$RUN247/diagnostics.log"
```

预期 `selectedOccurrenceCount=26`。退出码 0 表示全部取得逐对诊断，3 表示部分上下文缺少可用的产物，2 表示总清单或入口检查失败。上传 `ambiguity-diagnostics.json` 即可分析各组。若文件未生成，提供 `diagnostics.log`。汇总中的 `pairStatusCounts` 按标记、操作数和复合语句的顺序统计，保留同一条候选对应多对比较的情况。
