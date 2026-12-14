<!--
SPDX-FileCopyrightText: 2017-2026 Christopher Goes
SPDX-License-Identifier: MIT
-->

# How we would like patches made

- Against `main` (the 1.0.0 line, Python 3.9 and newer). The 0.9.x releases are on the `0.9.x` branch, which has a different layout.
- Keep it to the standard library. getmac has no runtime dependencies and must stay pure Python.
- Fix the root cause in one shared place when you can, instead of patching each `Method` separately.
- Add a regression test that fails before the fix, in the nearest existing file under `tests/` (usually `tests/test_getmac.py`, `tests/test_methods.py` or `tests/test_utils.py`). Follow how those tests mock command output.
- The code must pass `ruff format`, `ruff check` and `mypy` in strict mode (complete type annotations, and any `# type: ignore` names its error code). See `AGENTS.md`.
- Commit messages use Conventional Commits, for example `fix: pass interface names to commands as one argument`.
