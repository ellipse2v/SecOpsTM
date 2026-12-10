# Benchmarks without LLM, 2026-12-10 (main c0cc44a, after the multi-level PRs 88 to 96)

Rule engine only (`--no-ai`), run from a cloud container:

    python -m tooling.eval.spacesec_benchmark --out spacesec.json
    python -m tooling.eval.ukraine_benchmark --out ukraine.json
    python -m tooling.eval.webapp_benchmark --out webapp.json
    python -m tooling.eval.acse_benchmark --split dev --out acse.json
    python -m tooling.eval.aviation_benchmark --out aviation.json

ACSE: the 30 dev scenarios only; the held-out scenarios were not used.
Aviation: component + STRIDE matching (see the module docstring), an upper bound of the
LLM-judged scores of PR 86; the air traffic case is scored flat and as the 3-level project.
