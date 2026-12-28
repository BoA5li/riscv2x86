# Source after setting ROOT, PY, LOGDIR, BASE_BACKEND and the stage trap.
frontend_args=(--store "${FRONTEND_STORE:-$ROOT/riscv2x86-tools/frontends}"
               --record "$LOGDIR/environment.json")
if [[ -n ${FRONTEND:-} ]]; then frontend_args+=(--frontend "$FRONTEND"); fi
if [[ -n ${FRONTEND_SHA256:-} ]]; then frontend_args+=(--sha256 "$FRONTEND_SHA256"); fi
if [[ ${1:-} != --joint-only ]]; then frontend_args+=(--backend "$BASE_BACKEND"); fi
FRONTEND=$("$PY" experiment/frontend_store.py "${frontend_args[@]}") || exit 2
export FRONTEND RISCV2X86_TEST_FRONTEND="$FRONTEND" BASE_BACKEND
echo "FRONTEND=$FRONTEND"
sha256sum "$FRONTEND"
