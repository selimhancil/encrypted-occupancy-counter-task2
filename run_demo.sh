#!/bin/sh
# One command for the instructor demo: builds, runs all tests, then the demo.
set -e
cd "$(dirname "$0")"
make --no-print-directory test
echo
make --no-print-directory demo
