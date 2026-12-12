# GLM-5.3-flash (myrikko.ai) against Nemotron (NVIDIA NIM) on the live demos

Date: 2026-12-12. Commit: 6246883 (PR 108). Same settings for both providers: `ai_scope: system`,
quality profile, `--no-rag`, `threat_generation` and `debate` blocks unchanged, one provider
forced with `SECOPSTM_FORCE_PROVIDER` and only that provider `enabled: true` in the config.

| | Nemotron | GLM |
|---|---|---|
| Endpoint | `https://integrate.api.nvidia.com/v1` | `https://myrikko.ai/v1` (OpenAI-compatible, paid plan) |
| Model | `nvidia/nemotron-3.5-super-vl-120b-a12b`, review by `nvidia/nemotron-3-ultra-550b-a55b` | `glm-5.3-flash` for every call |
| max_tokens / timeout | 8192 / 240 s, reasoning off | 32000 / 400 s, reasoning cannot be turned off |

The first candidate was `deepseek-v4.1-flash-1017` on the same endpoint. It was dropped after one demo:
on the free plan the quota ran out after about ten requests, and with max_tokens 8192 both system review
calls were truncated (one stopped mid-JSON, the other spent the whole budget on reasoning and returned
nothing). Sylvain then moved to the paid plan and asked for `glm-5.3-flash` instead.

The GLM run was stopped after 3 of the 8 demos, with Sylvain's agreement: at that pace the remaining
five (two of them three-level projects, about 110 calls) would have taken 5 to 8 more hours.
Nemotron ran all eight.

## Results

| Demo | Nemotron: time / calls (failed) / AI threats kept of proposed | GLM: time / calls (failed) / AI threats kept of proposed |
|---|---|---|
| advanced-cloud-webapp | 4 min 45 / 28 (0) / 9 of 15 | 49 min 27 / 32 (2) / 8 of 15 |
| on-prem-enterprise-network | 6 min 26 / 32 (0) / 3 of 7 | 38 min 19 / 25 (3) / **0**: both review calls timed out at 400 s |
| air-traffic-control | 4 min 47 / 9 (0) / 8 of 15 | 7 min 05 / 6 (2) / **0**: review calls failed with `APIError: openai_error` |
| air-traffic-control-multilevel | 15 min 46 / 40 (0) / 20 of 54 | not run |
| control-tower-multilevel | 18 min 40 / 69 (1 bad JSON) / 27 of 71 | not run |
| px4-drone | 3 min 50 / 9 (0) / 7 of 12 | not run |
| radar-network | 3 min 33 / 9 (0) / 5 of 16 | not run |
| ship-radar | 3 min 57 / 10 (0) / 9 of 14 | not run |

On the three demos both providers ran: Nemotron took 16 min for 69 calls with none failed and kept
20 AI threats. GLM took 1 h 35 for 63 calls with 7 failed (2 timeouts at 400 s, 5 server errors) and
kept 8. Every run logged "is online", and no run fell back to the rules without saying so: the
failures are in the log and in the `AI run:` line. Neither provider had a truncated answer
(GLM had 32000 tokens). No duplicate titles within a demo for either provider.

Per call, GLM took about 80 s, against about 10 s for Nemotron. The system review calls (long
prompt, eight proposals) took 4 to 7 min on GLM and hit the 400 s timeout on the 40-element on-prem
model.

Other AI passes on the three demos:

| | Nemotron | GLM |
|---|---|---|
| CISO triage | 3 of 3 | 2 of 3 (none usable on advanced-cloud-webapp) |
| Red/Blue debate | 10 scenarios, 7 of 31 proposed steps accepted | 10 scenarios (1 red turn malformed and skipped), 5 of 35 accepted |
| Attack path narratives | 3 per demo | 3 per demo |

## Quality of the threats (advanced-cloud-webapp, the only demo with GLM threats)

Read by Claude, not by an expert.

GLM, 8 kept: IDOR/BOLA on customer orders and PII; a backdoored build shipped over the trusted SSH
deployment channel; MFA fatigue turning stuffed credentials into an OIDC session; client-controlled
prices and totals at checkout; operator error on the production database (shared admin account,
staging script run on production); OIDC signing-key rotation error locking out every customer;
regional facility failure destroying the database and its backups together; card data copied into
application logs. Each one names the component, the actor and the data of the model, and seven of the
eight are different kinds of event. The reviewer turned down 7 proposals, 2 for `compromised_start`
and 2 for `invented_fact` (a payment provider and a CDN certificate the model does not have).

Nemotron, 9 kept: two near-duplicates on production credentials stolen through the CI/CD server, two
on unencrypted backups (exfiltration and lost media), unauthorised deployment through a missing
approval gate, token forgery through weak signing-key storage, payment amount manipulation, a generic
"non-repudiation gap for payment transactions", and cloud provider staff with database access. Grounded
in the model too, but narrower: four of the nine cover two events.

Narratives: GLM's read better and explain why each step works ("the intrusion arrives through the same
channel as a routine release"); Nemotron's are shorter and end with an explicit business impact. One
GLM narrative asserts an "event injection flaw" in the API gateway that the model does not state.
About equal.

SESAR coverage on control-tower-multilevel could not be measured for GLM (not run).

## Verdict

GLM-5.3-flash through myrikko.ai is **worse than Nemotron for SecOpsTM** as things stand: 5 to 10
times slower, 7 failed calls out of 63 against 0 out of 69, and 2 of 3 demos ended with no AI threat
at all. When it does answer, its threats are a little sharper and more varied than Nemotron's (on one
demo, so that part is weak evidence). Nemotron stays the default provider. The eight Nemotron runs
above replace the demos pinned in `docs/demo/` (generated before PR 108).

Raw outputs and logs (not committed): `~/dev/github/SecOpsTM-deepseek-runs/` on the NAS
(`nvidia_nim/`, `openai/` for GLM, `openai_free_attempt/` for DeepSeek).
