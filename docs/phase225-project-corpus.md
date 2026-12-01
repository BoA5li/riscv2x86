# Phase225：原工程工作链的批量调度与范围核算

基线：Phase224 8d262dc40beccf885e6cb14dc92f9d03b89e5c52。

## 改动与边界

project-corpus 使用原 campaign、diagnostic、正式评估和可选 api-corpus --evaluate。
不新增翻译器、验证器，不修改原L0-L3语义、不降低ABI/内存/实例/意图前提。
原声明的全部工程case都会进入原诊断DAG；随后从同一checked preparation继续原正式评估，
不重复翻译。不完整翻译的原始报告经原check_translation检查后仍进入分母，
但不能据此授予独立审计或构建通过。机器清单失败不阻断原DAG内独立case；有checked preparation仍尝试正式评估。
一个配置的失败不会停止其他配置。已完成的failed/inconclusive不自动重试到通过。

没有API输入合同的配置也可翻译、构建、运行工程case、执行正式评估。
提供apiManifest时，原API批量分支再按每个任务自己的合同进行正式评估，
不能借用工程case替代API输入，也不能借用API观测替代完整程序证明。
scoped L2与正式层保留在不同字段；没有改写正式层通过状态。
这解决调度与可见性，不会凭空补齐程序级证明、对象不变量或运行绑定。
完整L0-L3仍按原合同判定；L3意图缺失仍必须报告。

分母是显式注册的captured configurations。它不是自动发现整个上游源码的证明。
未导入该清单的项目/编译配置不能算已覆盖；上游完整性字段始终为false。
历史index仅提供配置选择：当前verifier/CLI重新绑定，历史checkpoints不被消费。
不能从一个任务的回放历史推断已经完成全语料测试。

## 1. 取得代码

先保留原有结果，不覆盖目录。分块执行；任何异常先查看该步日志。

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
test -d "${PHASE224_PARENT:?请先恢复该变量}"
test -s "${CHAIN_REVIEW_OUT:?请先恢复该变量}/01-execution-index.json"
git -C "${REPO:?}" fetch origin phase225-original-project-corpus
```

```bash
PHASE225_TOOLING=$(mktemp -d "${REPO:?}/experiment/results/tooling-phase225-XXXXXX") && export PHASE225_TOOLING
git -C "${REPO:?}" worktree add --detach "${PHASE225_TOOLING:?}" origin/phase225-original-project-corpus
export PYTHONPATH="${PHASE225_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE225_CLI="${PHASE225_TOOLING:?}/experiment/automate_native_project.py"
git -C "${PHASE225_TOOLING:?}" rev-parse HEAD
```

## 2. 回归

```bash
python3 - <<'PY'
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ['PHASE225_TOOLING'])
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', (root / '.github/workflows/phase225-project-corpus.yml').read_text(), re.M)
if len(paths) != 55 or len(set(paths)) != 55 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
```

## 3. 从现有审查索引登记配置

```bash
PHASE225_PARENT=$(mktemp -d "${PHASE224_PARENT:?}/phase225-XXXXXX") && export PHASE225_PARENT
```

原来的API任务清单在索引中应只有一份；若不是一份，停止并选择实际需要的清单，不猜测。

```bash
PHASE225_API_MANIFEST=$(python3 - <<'PY'
import json, os
from pathlib import Path
rows = json.loads((Path(os.environ['CHAIN_REVIEW_OUT']) / '01-execution-index.json').read_text())
paths = sorted({r['path'] for r in rows if r.get('schemaVersion') == 'riscv2x86.original-api-corpus-input.v1'})
if len(paths) != 1:
    raise SystemExit('需要明确选择API manifest；候选=' + repr(paths))
print(paths[0])
PY
) && export PHASE225_API_MANIFEST
```

```bash
python3 "${PHASE225_CLI:?}" project-corpus-manifest --review-index "${CHAIN_REVIEW_OUT:?}/01-execution-index.json" --api-manifest "${PHASE225_API_MANIFEST:?}" --corpus-id registered-real-project-contexts --output "${PHASE225_PARENT:?}/manifest.json" > "${PHASE225_PARENT:?}/manifest.log" 2>&1
PHASE225_STATUS=$?
printf 'manifest_status=%s\n' "$PHASE225_STATUS"
```

manifest_status应为0。先检查manifest.json的contexts以及配置指向。
历史回放配置会按内容去重；若仍只有一个配置，这是现有登记范围，不能改标签制造多个种子。
如需增加其他真实语料/配置，应提供其原captured campaign plan：
project-corpus-manifest支持重复 --configuration；不能把普通源码路径当作captured plan。
不配置API分支时可以省略 --api-manifest，但输出会明确apiEvaluationConfigured=false。

## 4. 当前版本端到端执行

默认执行全部登记配置；没有默认max-contexts=1限制。
以下执行可能较耗时：运行原声明工程case及原正式评估，不只是读取保留字节。
不要删除或改写原输入合同以获得通过。

```bash
python3 "${PHASE225_CLI:?}" project-corpus --manifest "${PHASE225_PARENT:?}/manifest.json" --output "${PHASE225_PARENT:?}/corpus" --profile-output "${PHASE225_PARENT:?}/corpus-profile.json" > "${PHASE225_PARENT:?}/corpus.log" 2>&1
PHASE225_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE225_STATUS"
```

退出1：清单已获得终态归类（含blocked或未决），不是全部验证通过。
退出3：仍有尚未运行或中断任务；退出2：入口/检查异常。
progress中的allConfiguredStagesCompleted、workflowAccounted都不是semanticApproval。

明确使用 --max-contexts N 可以分批；原样 --resume 继续未执行项。
已完成的blocked/failed/inconclusive不会自动重跑。
进程中断的context使用新attempt，孤立文件不被视为有效checkpoint。
终态blocked需要修订原因后在新输出目录重新实验。

## 5. 独立检查

profile必须位于corpus目录之外。

```bash
python3 "${PHASE225_CLI:?}" check --input "${PHASE225_PARENT:?}/corpus/progress.json" --profile-output "${PHASE225_PARENT:?}/check-cached-profile.json" > "${PHASE225_PARENT:?}/check-cached.log" 2>&1
PHASE225_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE225_STATUS"
```

```bash
python3 "${PHASE225_CLI:?}" check --input "${PHASE225_PARENT:?}/corpus/progress.json" --verification-cache-mib 0 --profile-output "${PHASE225_PARENT:?}/check-no-cache-profile.json" > "${PHASE225_PARENT:?}/check-no-cache.log" 2>&1
PHASE225_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE225_STATUS"
cmp "${PHASE225_PARENT:?}/check-cached.log" "${PHASE225_PARENT:?}/check-no-cache.log"
PHASE225_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE225_STATUS"
```

三项均应0。检查不执行工具，也不填补未决证明。

## 6. 上传小摘要

```bash
python3 - <<'PY'
import json, os
from pathlib import Path
v = json.loads((Path(os.environ['PHASE225_PARENT']) / 'corpus/progress.json').read_text())
for k in ('plannedContextCount', 'statusCounts', 'allContextsAccounted', 'workflowAccounted',
          'allConfiguredStagesCompleted', 'discoveredFindingCount',
          'discoveryCompleteForRegisteredContexts', 'translationOutcomeCounts',
          'apiEvaluationConfigured', 'upstreamCorpusCompletenessVerified'):
    print(k + ':', v.get(k))
for row in v['contexts']:
    print('CONTEXT:', row['contextId'])
    print('FINDINGS:', json.dumps(row['findings'], ensure_ascii=False))
    diag = row['diagnostic'] or {}
    print('CASES:', diag.get('observedCaseCount'), '/', diag.get('plannedCaseCount'))
    formal = row['formal'] or {}
    print('FORMAL:', formal.get('evaluationStatus'))
    print('FACTS:', json.dumps(formal.get('originalEvaluation'), ensure_ascii=False))
    print('SCOPED_L2:', json.dumps(formal.get('scopedL2Acquisition'), ensure_ascii=False))
    print('FAILURES:', json.dumps(diag.get('currentAcquisitionFailures'), ensure_ascii=False))
api = v.get('api') or {}
print('API:', api.get('plannedTaskCount'), api.get('statusCounts'))
for row in v['records']:
    print('RECORD:', json.dumps(row, ensure_ascii=False))
PY
```

先提供commit、上述退出码、manifest.json和小摘要。发现具体失败后再提取对应case/阶段日志。
该批完成的是当前注册上下文的原流程回放，不得与完整上游语料覆盖混称。
