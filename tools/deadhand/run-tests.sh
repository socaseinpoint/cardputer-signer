#!/usr/bin/env bash
cd "$(dirname "$0")" && exec .venv/bin/python -m pytest -v test_deadhand.py "$@"
