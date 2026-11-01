#!/bin/bash

# Runs all tests from qulogTest.java with JBang.
# Usage: ./run-unit-tests.sh

set -euo pipefail

cd "$(dirname "$0")"

# Use jbang from PATH. When it is not there, use the one installed with SDKMAN.

if command -v jbang &>/dev/null; then
  JBANG=jbang
elif [[ -x "$HOME/.sdkman/candidates/jbang/current/bin/jbang" ]]; then
  JBANG="$HOME/.sdkman/candidates/jbang/current/bin/jbang"
else
  echo "JBang not found. Install it first, see README.md." >&2
  exit 1
fi

exec "$JBANG" qulogTest.java "$@"
