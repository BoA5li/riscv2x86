# GMP 共用宏位置的 AST 对账

Phase245 的 86 条歧义都出现于共用位置键，每条对应 2、5 或 6 份 Clang 标记踪迹。Phase246 保留完整标记相等条件，并对这些位置额外采集原始源码 AST。新采集的 ASM 激活清单必须重现 Phase240 的记录，然后才用 AST 路径在原始 AST 中取对应节点。路径只在同一侧已核验的 AST 内查找节点。跨源文件和派生文件的对应依靠完整 asm 标记、操作数 AST 和最近 C 复合语句。比较保留类型、表达式及局部初始化信息，忽略两侧不同的物理位置和进程内 AST 节点身份。对应必须双向唯一，证据不足的竞争候选会保留歧义。

## 使用已有实验输入复验

在实验容器的 riscv2x86 仓库根目录执行。使用已检出的 `TOOLING246`。按 [Phase245 指南](phase245-gmp-token-provenance.md) 恢复原发现环境、`PY`、`QUAL_PATH`、`DISCOVERY`、`FULL`、`RECOVERY` 和可选的 `CAMPAIGN_ARGS`。

```bash
RUN246=$(mktemp -d "$REPO/experiment/results/phase246-gmp-XXXXXX")
STATUS246=0
env PATH="$QUAL_PATH" "$PY" "${TOOLING246:?}/experiment/reconcile_gmp_qualification.py" \
  --discovery-dir "$DISCOVERY" --qualification "$FULL" --qualification "$RECOVERY" \
  "${CAMPAIGN_ARGS[@]}" --output "$RUN246/reconciliation.json" \
  --token-evidence-dir "$RUN246/token-evidence" \
  > "$RUN246/reconciliation.log" 2>&1 || STATUS246=$?
printf 'status=%s result=%s\n' "$STATUS246" "$RUN246"
tail -n 10 "$RUN246/reconciliation.log"
```

真实构建输入和编译器必须与记录一致。新命令只对歧义上下文采集标记和原始 AST，复用已有 GCC 派生输入和绑定包。预期 256 条位置唯一与 2 条缺少派生证据的记录保留原分类。原来 86 条中通过标记与上下文双向核对的条目转为 `unique_token_provenance_match`，对应项带有 `operandContextIdentity` 和 `enclosingCompoundIdentity`。退出码 3 表示已生成报告，正式翻译资格仍待核验。

```bash
"$PY" - "$RUN246/reconciliation.json" <<'PY'
import json
import sys
from collections import Counter
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text())
print(report["mappingStatusCounts"])
print("remaining:", dict(Counter(
    row.get("tokenProvenanceBlocker", "context collection failed")
    for row in report["occurrences"] if row["mappingStatus"] == "ambiguous_position_match"
)))
print("context blockers:", dict(Counter(
    evidence.get("blocker") or evidence.get("astContextBlocker")
    for row in report["contexts"] if (evidence := row.get("tokenEvidence"))
    and (evidence.get("blocker") or evidence.get("astContextBlocker"))
)))
PY
```

上下文证据缺失、相同或不能区分时，记录继续保持歧义。汇编位置对应完成后，仍须由正式翻译主链证明和物化，并验证原工程构建与测试入口。
