from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]


def test_regular_ci_covers_required_evaluation_contracts_and_full_l0():
    workflow = (ROOT / ".github/workflows/phase8-l0.yml").read_text()
    assert "phase10-evaluation-ci-matrix" in workflow
    assert "evaluation-contract-fixtures:" in workflow
    assert "test_translation_attempt.py" in workflow
    assert "test_candidate_materialization.py" in workflow
    assert "test_writeback_promotion.py" in workflow
    assert "test_evaluation_aggregate.py" in workflow
    assert workflow.count("--matrix-profile full") == 2
    assert "--matrix-profile smoke" not in workflow
    assert "gcc-riscv64-linux-gnu clang binutils" in workflow
    assert "run_real_l1_differential.py --random-cases 4" in workflow
    assert "real-sanitizer-negatives:" in workflow


def test_paper_workflow_separates_fixtures_from_real_corpus_and_archives_failures():
    workflow = (ROOT / ".github/workflows/phase10-paper-evaluation.yml").read_text()
    assert "phase10-paper-evaluation-reporting" in workflow
    assert "paper-schema-and-metric-fixtures:" in workflow
    assert "real-corpus-evaluation:" in workflow
    assert "PAPER_CORPUS_RUNNER_ENABLED" in workflow
    assert "riscv2x86_py.corpus_evaluation_cli" in workflow
    assert "if: always()" in workflow
    assert "retention-days: 90" in workflow
    assert "paper.real-corpus-runner-not-configured" in workflow


def test_nightly_declares_full_matrix_expanded_domain_and_controlled_routes():
    workflow = (ROOT / ".github/workflows/phase10-evaluation-nightly.yml").read_text()
    assert 'cron: "17 3 * * *"' in workflow
    assert workflow.count("--matrix-profile full") == 2
    assert "--random-cases 256" in workflow
    assert "test_l2_concurrency_runner.py" in workflow
    assert "test_l2_privileged_runner.py" in workflow
    assert "CONCURRENCY_RUNNER_ENABLED" in workflow
    assert "CONCURRENCY_EVALUATION_REQUEST_PATH" in workflow
    assert "PRIVILEGED_RUNNER_ENABLED" in workflow
    assert "L3_CONTROLLED_RUNNER_ENABLED" in workflow
    assert workflow.count("riscv2x86_py.evaluation_cli") == 3
    assert "--source-program-artifact" not in workflow
    assert "nightly.controlled-runner-not-configured" in workflow
    assert "if-no-files-found: error" in workflow
    assert not (ROOT / ".github/workflows/phase8-l3-nightly.yml").exists()


def test_real_driver_profiles_are_explicit_cli_contracts():
    for script, marker in (
        ("run_real_l0_matrix.py", "--matrix-profile {smoke,full}"),
        ("run_real_l1_differential.py", "--random-cases"),
    ):
        result = subprocess.run(
            [sys.executable, str(ROOT / "pytools/tests" / script), "--help"],
            env={"PYTHONPATH": str(ROOT / "pytools")}, text=True,
            capture_output=True, check=False,
        )
        assert result.returncode == 0
        assert marker in result.stdout


def test_l3_ci_separates_deterministic_contracts_from_controlled_hardware():
    workflow = (ROOT / ".github/workflows/phase13-l3-aggregation-and-ci.yml").read_text()
    assert "contracts-and-coverage:" in workflow
    assert "test_l3_batch_coverage.py" in workflow
    assert "controlled-experiments:" in workflow
    assert "configured-experiments:" in workflow
    assert "l3.environment.controlled-runner-unavailable" in workflow
    assert "'status': status" in workflow
    assert "'architecturalIntentVerified': False" in workflow
    assert "--l3-provider-directory" in workflow
    assert "if: always()" in workflow
