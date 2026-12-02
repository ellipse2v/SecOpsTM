# test_runs

`run_matrix.py` runs every SecOpsTM CLI combination and keeps each run's artifacts.

    python test_runs/run_matrix.py test_runs/<date>          # full run (~6 min)
    ONLY=gate_,diff_ python test_runs/run_matrix.py test_runs/<date>   # rerun a subset

Per run: `index.html` (links to every report/diagram), `SUMMARY.md`, `results.json`,
`FINDINGS.md`, and `cases/<id>/` with `cmd.txt`, `stdout.txt`, `stderr.txt` and the output folder.
