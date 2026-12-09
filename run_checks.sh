#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "== compile =="
python3 -m compileall -q bgp_handoff_validator tests validate.py

echo "== unit/integration tests =="
python3 -m unittest discover -s tests -v

echo "== quick acceptance =="
python3 validate.py acceptance --seeds 7 --fail-on-failure
