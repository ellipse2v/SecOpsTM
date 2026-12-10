# Copyright 2025 ellipse2v
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Application-layer threat rules: OWASP Top 10 (2021), OWASP API Security Top 10 (2023)
and OWASP Top 10 for LLM Applications (2025).

The infrastructure rules of ``threat_rules.py`` describe hosts, networks and flows. Without an
LLM they produced no application-layer threat at all (no injection, XSS, CSRF, broken access
control, SSRF...), which the AzureGoat and VulnBank benchmark showed (``python -m
tooling.eval.webapp_benchmark``). These rules add the standard OWASP checklist items to the
components that run application code, the way Microsoft Threat Modeling Tool does per stencil.

Sources:
- OWASP Top 10:2021, https://owasp.org/Top10/
- OWASP API Security Top 10 2023, https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP Top 10 for LLM Applications 2025, https://genai.owasp.org/llm-top-10/
"""


def _t(description, stride, attack_ids=(), capec_ids=(), impact=4, likelihood=4, mitigations=()):
    threat = {"description": description, "stride_category": stride,
              "attack_ids": list(attack_ids), "impact": impact, "likelihood": likelihood,
              "mitigations": list(mitigations)}
    if capec_ids:
        threat["capec_ids"] = list(capec_ids)
    return threat


# Internet-facing components that run application code and serve HTTP requests.
_WEB_APP_TYPES = ["web-server", "app-server", "faas"]

_WEB_APP_THREATS = [
    _t("Injection (SQL, NoSQL, OS command or template) through request parameters that {name} "
       "places in queries or commands without parameterisation or validation (OWASP A03)",
       "Tampering", ["T1190"], ["CAPEC-66", "CAPEC-676", "CAPEC-88"], impact=5,
       mitigations=["Use parameterized queries and safe APIs for every query, command and template",
                    "Run the application with a database account limited to the tables and operations it needs"]),
    _t("Cross-site scripting: user-supplied content stored or reflected by {name} runs as script "
       "in other users' browsers, stealing their session or acting on their behalf (OWASP A03)",
       "Tampering", ["T1059.007", "T1189"], ["CAPEC-63", "CAPEC-591", "CAPEC-592"],
       mitigations=["Encode output for its context with an auto-escaping template engine",
                    "Deploy a Content Security Policy without unsafe-inline and set session cookies HttpOnly"]),
    _t("Cross-site request forgery: state-changing requests to {name} are accepted from another "
       "site without an anti-CSRF token or SameSite cookie check (OWASP A01)",
       "Spoofing", ["T1185"], ["CAPEC-62"], likelihood=3,
       mitigations=["Require an anti-CSRF token on state-changing requests",
                    "Set session cookies to SameSite=Lax or Strict"]),
    _t("Broken object level authorization (IDOR): {name} reads or changes records chosen by a "
       "client-supplied identifier without checking that they belong to the caller, giving "
       "access to other users' accounts and data (OWASP A01, API1)",
       "Elevation of Privilege", ["T1078"], impact=5,
       mitigations=["Check on the server, for every object access, that the record belongs to the caller",
                    "Add automated tests that request another user's objects"]),
    _t("Mass assignment and excessive data exposure: {name} binds client JSON to internal fields "
       "(role, balance, limits, price) and returns more properties than the client needs "
       "(OWASP API3 broken object property level authorization)",
       "Elevation of Privilege", ["T1078"],
       mitigations=["Bind requests to an explicit allowlist of fields",
                    "Return dedicated response objects instead of the database entity"]),
    _t("Server-side request forgery: a URL accepted by {name} (import, webhook, preview) makes the "
       "server fetch internal addresses, local files or the cloud metadata service and its "
       "credentials (OWASP A10)",
       "Information Disclosure", ["T1552.005"], ["CAPEC-664"],
       mitigations=["Allowlist the destinations the server may fetch and block private, loopback and link-local addresses",
                    "Require IMDSv2 or disable the cloud metadata service"]),
    _t("Weak session and token handling in {name}: long-lived or non-expiring session tokens or "
       "JWTs, no server-side invalidation on logout, weak or default signing secret, tokens "
       "accepted after password change, tokens or keys sent in URLs where logs, history and the "
       "Referer header keep them (OWASP A07)",
       "Spoofing", ["T1550.001", "T1528"], ["CAPEC-196"],
       mitigations=["Issue short-lived tokens and revoke them on the server at logout and password change",
                    "Sign tokens with a strong, rotated key and reject unexpected algorithms"]),
    _t("Brute force and enumeration of login, password reset codes, PINs and one-time codes on "
       "{name} because it has no rate limiting, lockout or CAPTCHA (OWASP A07, API4)",
       "Spoofing", ["T1110"], ["CAPEC-49", "CAPEC-112", "CAPEC-50"],
       mitigations=["Rate-limit and temporarily lock attempts per account and per source",
                    "Offer multi-factor authentication and expire one-time codes after a few failures"]),
    _t("Security misconfiguration of {name}: debug mode, verbose error messages and stack traces, "
       "default credentials or exposed configuration files disclose internals to attackers "
       "(OWASP A05)",
       "Information Disclosure", ["T1592.002"], ["CAPEC-54", "CAPEC-215"], likelihood=3,
       mitigations=["Disable debug mode and return generic error messages in production",
                    "Check the deployed configuration against a hardened baseline at each release"]),
    _t("Business logic abuse of {name}: amounts, quantities, limits and recipients are trusted "
       "from the client (negative or oversized values, skipped steps), sensitive transactions "
       "are not confirmed by a second factor (no step-up verification), and concurrent requests "
       "race on balance or stock updates (OWASP A04)",
       "Tampering", ["T1565.001"], ["CAPEC-26", "CAPEC-29"], likelihood=3,
       mitigations=["Recompute amounts, limits and workflow state on the server",
                    "Update balances and stock in atomic transactions"]),
]

_WEB_APP_SECRETS = [
    _t("Credentials, keys and connection strings kept in the environment, application settings "
       "or configuration files of {name} are exposed to anyone who can read them (local file "
       "read through SSRF or path traversal, code injection, debug endpoints) (OWASP A02, A05)",
       "Information Disclosure", ["T1552.001", "T1552.005"], impact=5, likelihood=3,
       mitigations=["Move secrets to a vault and read them at run time with a workload identity",
                    "Rotate the secrets and limit each one to a single service"]),
]

_BROWSER_THREATS = [
    _t("Session tokens kept in browser storage (localStorage, sessionStorage) by {name} can be "
       "read by any script injected into the page (OWASP A07)",
       "Information Disclosure", ["T1539", "T1528"], ["CAPEC-593"], likelihood=3,
       mitigations=["Keep the session in an HttpOnly, Secure, SameSite cookie instead of browser storage"]),
    _t("DOM-based cross-site scripting in {name}: data from the URL, messages or API responses is "
       "written to the page without encoding (OWASP A03)",
       "Tampering", ["T1059.007"], ["CAPEC-588"], likelihood=3,
       mitigations=["Write untrusted data with textContent or a sanitizer, never innerHTML",
                    "Enforce Trusted Types through the Content Security Policy"]),
]

_FILE_STORE_THREATS = [
    _t("Path traversal: a file name or path supplied by a user escapes the intended directory of "
       "{name} to read or overwrite other files (OWASP A01)",
       "Tampering", ["T1005"], ["CAPEC-126", "CAPEC-139"],
       mitigations=["Generate file names on the server and check that the resolved path stays in the intended directory"]),
    _t("Unrestricted file upload to {name}: no type, content or size check lets attackers store "
       "scripts or web shells that are later served or executed, or fill the disk (OWASP A04)",
       "Elevation of Privilege", ["T1505.003"], ["CAPEC-650", "CAPEC-1"],
       mitigations=["Check type, content and size, and rename uploaded files",
                    "Store uploads outside the web root, or on a separate domain, without execute rights"]),
]

_PAYMENT_THREATS = [
    _t("Detailed decline reasons and debug data returned by {name} tell an attacker which part of a "
       "stolen card is wrong (card testing) and reveal internals (OWASP A05)",
       "Information Disclosure", ["T1592.002"], ["CAPEC-54"], likelihood=4,
       mitigations=["Return one generic decline message and keep the detailed reason in server logs",
                    "Detect and block series of small failed charges from the same client"]),
    _t("Missing idempotency and replay protection on {name}: a replayed or retried charge request "
       "is processed twice, and concurrent requests race on balances (OWASP API6)",
       "Tampering", ["T1565.001"], ["CAPEC-60", "CAPEC-29"],
       mitigations=["Require an idempotency key on each charge request and reject a key already seen",
                    "Lock the account row while its balance changes"]),
    _t("Card data and merchant API keys handled by {name} are stored or returned in plaintext, or "
       "raw card numbers and CVV are accepted outside a PCI DSS scope (OWASP A02)",
       "Information Disclosure", ["T1552.001", "T1213"], ["CAPEC-37"], impact=5, likelihood=3,
       mitigations=["Replace card numbers with the payment provider's tokens and never store the CVV",
                    "Keep merchant keys in a vault or HSM and mask card data in responses and logs"]),
    _t("Predictable identifiers generated by {name} (card numbers, payment references, "
       "authorization codes) let attackers guess and use other customers' objects (OWASP A02)",
       "Spoofing", ["T1110"], ["CAPEC-112"], likelihood=3,
       mitigations=["Generate identifiers and codes with a cryptographic random generator",
                    "Limit and alert on repeated lookups of unknown identifiers"]),
    _t("Broken object level authorization on {name}: payments, cards or merchants are looked up "
       "by identifier without checking the caller's ownership (OWASP API1)",
       "Elevation of Privilege", ["T1078"], impact=5,
       mitigations=["Check the caller's ownership of each payment, card and merchant on the server"]),
]

# OWASP Top 10 for LLM Applications 2025. ATT&CK has no technique for prompt injection;
# MITRE ATLAS ids are given in the text.
_LLM_THREATS = [
    _t("Prompt injection: instructions in user messages or in retrieved content (documents, web "
       "pages, database fields) override the system prompt of {name} and change what it says or "
       "does, including role override and jailbreaks (OWASP LLM01, ATLAS AML.T0051)",
       "Tampering", ["T1059"], impact=5, likelihood=5,
       mitigations=["Give the model no right that its user does not have, and ask for human approval of sensitive actions",
                    "Separate retrieved content from instructions and treat the model's output as untrusted"]),
    _t("Sensitive information disclosure by {name}: the model reveals other customers' data, "
       "secrets or internal details placed in its context (OWASP LLM02)",
       "Information Disclosure", ["T1213"], impact=5,
       mitigations=["Put in the context only data that the current user may read",
                    "Filter secrets and personal data from the model's inputs and outputs"]),
    _t("System prompt leakage: {name} can be made to reveal its system prompt, configuration, "
       "model details and the access rules written there (OWASP LLM07)",
       "Information Disclosure", ["T1592"], likelihood=4,
       mitigations=["Keep secrets and access rules out of the system prompt and enforce them in code"]),
    _t("Excessive agency: {name} reads or changes data through tools or direct database access "
       "with its own service rights instead of the end user's authorization, so a manipulated "
       "model reaches records the user may not see (OWASP LLM06)",
       "Elevation of Privilege", ["T1078"], impact=5,
       mitigations=["Call tools and databases with the end user's identity, not a service account",
                    "Reduce the tools to the minimum and confirm actions that change data"]),
    _t("Improper output handling: text produced by {name} is rendered as HTML or markdown, or used "
       "in queries and commands, without validation (OWASP LLM05)",
       "Tampering", ["T1059.007"], ["CAPEC-63"],
       mitigations=["Encode or sanitize the model's output before display and never run it as a query or command"]),
    _t("Unbounded consumption: unauthenticated or unthrottled requests to {name} exhaust the model "
       "quota and run up provider cost (OWASP LLM10)",
       "Denial of Service", ["T1496", "T1499.003"], likelihood=3,
       mitigations=["Authenticate callers and set quotas on requests and tokens per user",
                    "Set a spending limit with an alert at the provider"]),
]


# GraphQL endpoints: one URL serves the whole schema, so its rules sit on the flow.
_GRAPHQL_THREATS = [
    _t("Schema introspection is left on: anyone who reaches {sink.name} lists every type, query, "
       "mutation and field it serves, including the ones meant for administrators (OWASP API9)",
       "Information Disclosure", ["T1592.002"], ["CAPEC-54"], likelihood=4,
       mitigations=["Turn introspection off in production and publish the schema only to authorized clients"]),
    _t("Raw GraphQL error messages from {sink.name} disclose field names, resolver code and stack "
       "traces (OWASP A05)",
       "Information Disclosure", ["T1592.002"], ["CAPEC-54"],
       mitigations=["Mask errors in production and log the details on the server only"]),
    _t("Missing authorization on each field and resolver (it is checked only at the endpoint): a "
       "query sent to {sink.name} reaches admin-scoped fields or other users' records (OWASP API1, API5)",
       "Elevation of Privilege", ["T1078"], impact=5,
       mitigations=["Check the caller's rights in every resolver, not only at the endpoint",
                    "Test admin-scoped fields and other users' identifiers with a customer token"]),
    _t("Deeply nested, aliased or batched queries make {sink.name} run thousands of resolvers for one "
       "request (OWASP API4)",
       "Denial of Service", ["T1499.003"],
       mitigations=["Limit query depth, complexity and the number of aliases and batched operations"]),
]

GRAPHQL_FLOW_RULES = [{"conditions": {"protocol": "GraphQL"}, "threats": _GRAPHQL_THREATS}]


def _per_type(types, threats, **extra):
    return [{"conditions": {"type": t, **extra}, "threats": threats} for t in types]


WEB_APP_SERVER_RULES = (
    _per_type(_WEB_APP_TYPES, _WEB_APP_THREATS, exposed=True)
    + _per_type(_WEB_APP_TYPES, _WEB_APP_SECRETS, exposed=True, credentials_stored=True)
    + _per_type(["client-browser"], _BROWSER_THREATS)
    + _per_type(["file-server"], _FILE_STORE_THREATS, fed_by_web_app=True)
    + _per_type(["payment-gateway"], _PAYMENT_THREATS)
    + _per_type(["llm-app"], _LLM_THREATS)
)
