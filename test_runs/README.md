# test_runs

`run_matrix.py` runs every SecOpsTM CLI combination (124 cases) and keeps each run's artifacts.

    python test_runs/run_matrix.py test_runs/<date>                    # full run (~6 min)
    ONLY=gate_,diff_ python test_runs/run_matrix.py test_runs/<date>   # rerun a subset

A run writes `SUMMARY.md`, `results.json` and `cases/<id>/` (command, logs, output folder).
Run outputs are git-ignored and never committed. The full
`cases/` folder is about 530 MB; regenerate it locally to browse every report.
