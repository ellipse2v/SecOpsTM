# ACSE-Eval derived files

The models in threatModel_Template/ACSE_Eval/<scenario>/ (model.md and BOM/) are
converted from each scenario's `diagram.py`, and the `ground_truth.yaml` files in
tooling/eval/fixtures/acse_eval/<scenario>/ keep its expert `threat-model.json`. Both
come from the ACSE-Eval dataset (Munshi et al., "ACSE-Eval: Can LLMs threat model
real-world cloud infrastructure?", arXiv 2505.11565). Source: https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval
(dataset card: CC BY-SA 4.0; `data-metadata.json` says MIT). These files are shared
under CC BY-SA 4.0 with attribution to the ACSE-Eval authors. They were generated with
`python -m tooling.eval.acse_eval_import`; regenerate them rather than editing them.
