# ACSE-Eval benchmark: SecOpsTM against 100 expert cloud threat models (2026-12-06)

Source: Munshi et al., "ACSE-Eval: Can LLMs threat model real-world cloud infrastructure?",
arXiv 2505.11565 (May 2025), https://arxiv.org/abs/2505.11565. Dataset:
https://huggingface.co/datasets/ACSE-Eval/ACSE-Eval (commit 9cd96f3, CC BY-SA 4.0).

## Setup

- 100 AWS scenarios. `tooling/eval/acse_eval_import.py` reads each `diagram.py` with `ast`
  (it never runs it) and writes `threatModel_Template/ACSE_Eval/<scenario>/model.md` with a
  placeholder BOM per server. The expert `threat-model.json` (618 threats) becomes
  `tooling/eval/fixtures/acse_eval/<scenario>/ground_truth.yaml`.
- Server types, boundary trust and protocols are inferred by the importer. 16 diagrams
  without any user get one implicit Internet user at their CDN/API gateway/load balancer/WAF;
  6 have no entry point at all.
- SecOpsTM main + this branch, no LLM, no RAG: `python -m tooling.eval.acse_benchmark -v
  --out tooling/eval/results/acse-eval-baseline.json` (about 10 minutes).

## Results (no LLM)

| Metric | SecOpsTM | Best LLM in the paper (Table 3) |
|---|---|---|
| ATT&CK recall, strict (parent technique ids, from technique fields) | **60%**, precision 23% | n/a |
| ATT&CK recall, paper-style (substring in the output) | **66%** | 49.9% (GPT-4.1, 3-shot, IaC+CRC) |
| CWE recall, strict (CWEs of the threats' CAPEC patterns) | 53%, precision 3% | n/a |
| CWE recall, paper-style | **54%** | 37.3% (GPT-4.1, 0-shot, IaC) |
| STRIDE, paper-style (category names in the output) | 100% | 98.4% (Gemini 2.5 Pro, 0-shot) |
| STRIDE, per expert threat (all its categories on a matched component) | 535/618 = 87% | n/a |

The paper's scorer only measures recall, with a substring match on the whole output: SecOpsTM's
JSON quotes other technique ids inside technique descriptions, which inflates the paper-style
figure a little. The strict line is the one to track. STRIDE is not a discriminating metric
for a tool that applies STRIDE to every element.

## What SecOpsTM misses most

ATT&CK techniques most often missed (scenarios): T1530 Data from Cloud Storage (72),
T1498 Network DoS (27), T1550 Use Alternate Authentication Material (18), T1548 Abuse
Elevation Control (16), T1040 Network Sniffing (14), T1133 External Remote Services (12),
T1537 Transfer Data to Cloud Account (10). A rule on `object-storage` servers alone would
recover most of the T1530 misses.

GDAF produced no attack path on these models: they have no `gdaf_context` (objectives and
actors), so only the STRIDE threats are scored.

## Limits

- The models are converted automatically; a human would add data, authentication and
  encryption attributes that change the rules that fire.
- The ground truth was written with help from Claude 3.5 Sonnet and reviewed by engineers.
- Precision is a lower bound: a technique absent from the expert model may still be valid.
