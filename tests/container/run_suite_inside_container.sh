#!/usr/bin/env bash
set -euo pipefail

echo "================================================================="
echo " Phase 1: Running Rust Core Integration Tests (Loop 1 & Loop 2)..."
echo "================================================================="
cargo test --test loop1_loop2_tests -- --nocapture

echo "================================================================="
echo " Phase 2: Building Python SDK & PyO3 FFI Extension (Loop 3)..."
echo "================================================================="
maturin develop

echo "================================================================="
echo " Phase 3: Running Python SDK Test Suite (Loop 3 Assertions)..."
echo "================================================================="
pytest -v tests/test_sdk.py

echo "================================================================="
echo " Phase 4: Running Real Linux Kernel Execution Tests..."
echo "================================================================="
pytest -v tests/test_real_execution.py

echo "================================================================="
echo " Phase 5: Running Production-Ready Examples (Loop 7)..."
echo "================================================================="
pytest -v tests/test_examples.py

echo "================================================================="
echo " Phase 6: Running System-One Decision Layer Suite (Loop 13)..."
echo "================================================================="
pytest -v tests/test_decision.py

echo "================================================================="
echo " Phase 7: Running Trial, MCP & Real Workspace Suite..."
echo "================================================================="
pytest -v tests/test_trial_and_mcp.py tests/test_workspace_trial_real.py tests/test_release_regressions.py tests/test_architecture_and_contracts.py tests/test_cross_language_parity.py

echo "================================================================="
echo " Phase 8: Running Standalone C99/C++17 libdryexec Verification..."
echo "================================================================="
./scripts/test-c.sh
