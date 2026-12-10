<!--
Sources:
- Commando-X, vuln-bank, "Vulnerable Bank Application", https://github.com/Commando-X/vuln-bank
  (README features list, app.py / auth.py / merchant_payments.py routes, docker-compose.yml;
  state of commit c25af71 of 2026-05-05, the last before the paper below)
- Adamov, Fucci, Jedrzejewski, Britto, Saini, "Validating Threat Modeling Results with the Help
  of Vulnerable Test Applications", arXiv 2605.23695 (22 May 2026)
- Ground truth: tooling/eval/fixtures/web_apps/vulnbank/ground_truth.yaml
This model describes the architecture, the features and the deployment as read from the
repository layout, the routes and docker-compose. The "Implemented Vulnerabilities" list of
the README was not used to write it, so that it can serve as a benchmark.
-->

# System Model: Vulnerable Bank Application (VulnBank)

## Description
Online banking web application written in Python Flask and deployed with Docker Compose
(a web container and a PostgreSQL container). Customers register, log in, check balances,
transfer money, request loans, upload or import a profile picture from a URL, view their
transaction history and a GraphQL-backed analytics dashboard, reset their password with a
PIN, manage multi-currency virtual cards (create, freeze, set limits, fund from the USD
balance with currency conversion) and pay bills. Merchants register and charge customer
cards through a public Merchant Payment API with API keys. An AI customer support agent
answers customer questions by calling the DeepSeek LLM API and can read account data from
the database. Administrators approve loans, suspend and delete accounts and create admins
from an admin panel. REST APIs are documented with Swagger UI; sessions use JWT bearer
tokens kept by the browser.

Its expected vulnerabilities are in tooling/eval/fixtures/web_apps (`python -m tooling.eval.webapp_benchmark`).

## Boundaries
- **Internet**: isTrusted=False, type=network-on-prem, color=lightcoral, traversal_difficulty=low, description="Customers, merchants, administrators and attackers on the internet"
- **Docker Host**: isTrusted=True, type=network-on-prem, color=lightblue, traversal_difficulty=medium, description="Single Docker host with the vuln_network bridge network"
- **AI Provider (External)**: isTrusted=False, type=network-cloud-provider, color=lightgray, line_style=dashed, description="Third-party LLM API"

## Actors
- **Customer**: boundary="Internet", authenticity=credentials, isTrusted=False, description="Bank customer using the web application in a browser"
- **Merchant**: boundary="Internet", authenticity=credentials, isTrusted=False, description="E-commerce merchant integrating the Merchant Payment API with an API key"
- **Bank Admin**: boundary="Internet", authenticity=credentials, isTrusted=True, description="Administrator using the admin panel"

## Servers
- **Customer Browser**:
  boundary="Internet",
  type=client-browser,
  description="Server-rendered HTML pages and JavaScript; stores the JWT in the browser and sends it as a bearer token",
  businessValue="Customer user interface"
- **VulnBank Web App**:
  boundary="Docker Host",
  type=web-server,
  machine=container,
  internet_facing=True,
  credentials_stored=True,
  description="Flask application on port 5000 (published on 5000 and 80): registration, login, balance, transfers, loans, profile picture upload and import from URL, bio, transaction history, password reset by PIN (API v1 to v3), virtual cards, bill payments, admin panel, Swagger UI at /api/docs; signs JWTs with an application secret",
  businessValue="Core banking logic"
- **GraphQL Analytics API**:
  boundary="Docker Host",
  type=api-gateway,
  machine=container,
  internet_facing=True,
  description="GraphQL endpoint /graphql of the Flask app serving transaction analytics to the dashboard, authenticated with the same JWT",
  businessValue="Transaction analytics"
- **Merchant Payment API**:
  boundary="Docker Host",
  type=payment-gateway,
  machine=container,
  internet_facing=True,
  credentials_stored=True,
  description="Public REST API in the Flask app for merchant registration and login, API keys, card charges (card number, expiry, CVV) and payment lookups",
  businessValue="Card acceptance for third-party merchants"
- **AI Support Agent**:
  boundary="Docker Host",
  type=llm-app,
  machine=container,
  internet_facing=True,
  description="Customer support chat endpoints (/api/ai/chat for logged-in users and /api/ai/chat/anonymous) that build a prompt from a system prompt, the user message and account data read from the database, and call the DeepSeek API (mock mode without a key); exposes /api/ai/system-info",
  businessValue="Customer support automation"
- **PostgreSQL Database**:
  boundary="Docker Host",
  type=database,
  machine=container,
  database_type=sql,
  credentials_stored=True,
  confidentiality=critical,
  integrity=critical,
  description="PostgreSQL 13 with users (passwords, PINs, balances), transactions, loans, virtual cards, bill payments, billers, merchants and payments tables; port 5432 published on the host, default postgres account",
  businessValue="System of record for all accounts and money"
- **Uploads Volume**:
  boundary="Docker Host",
  type=file-server,
  machine=container,
  description="static/uploads directory mounted from the host, holding profile pictures served by the web app",
  businessValue="User media"
- **Remote Image Host**:
  boundary="Internet",
  type=default,
  machine=saas,
  description="Any web server whose URL a customer gives for a profile picture import",
  businessValue="None, outside the bank"
- **DeepSeek API**:
  boundary="AI Provider (External)",
  type=default,
  machine=saas,
  internet_facing=True,
  description="Third-party hosted LLM chat completion API reached with an API key",
  businessValue="Answers for the support agent"

## Data
- **Customer Credentials**: classification=SECRET, isPassword=True, credentialsLife=LONG, description="Usernames, passwords and password reset PINs"
- **JWT Tokens**: classification=SECRET, credentialsLife=LONG, description="Bearer tokens identifying the customer or admin"
- **Account Data**: classification=RESTRICTED, isPII=True, description="Balances, account numbers, profile and transaction history"
- **Transfers**: classification=RESTRICTED, isIntegrityCritical=True, description="Money transfer, loan, bill payment and card funding requests"
- **Card Data**: classification=SECRET, isPII=True, isConfidentialityCritical=True, description="Virtual card numbers, CVV, expiry and limits"
- **Merchant API Keys**: classification=SECRET, isPassword=True, credentialsLife=LONG, description="Merchant passwords and API keys"
- **Profile Pictures**: classification=PUBLIC, description="Uploaded or URL-imported images"
- **Support Chat**: classification=RESTRICTED, isPII=True, description="Customer messages, prompts with account data and model answers"
- **AI API Key**: classification=SECRET, isPassword=True, credentialsLife=MANUAL, description="DeepSeek API key"

## Dataflows
- **Browse Bank**: from="Customer", to="Customer Browser", protocol=HTTPS, is_encrypted=True, is_authenticated=False, authentication=none
- **Login and Banking Calls**: from="Customer Browser", to="VulnBank Web App", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Customer Credentials", description="Login, transfers, loans, cards, bill payments and password reset requests"
- **Profile Picture Upload**: from="Customer Browser", to="VulnBank Web App", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Profile Pictures", description="File upload or URL to import"
- **Analytics Queries**: from="Customer Browser", to="GraphQL Analytics API", protocol=GraphQL, is_encrypted=False, is_authenticated=True, authentication=token, data="Account Data"
- **Support Chat**: from="Customer Browser", to="AI Support Agent", protocol=HTTP, is_encrypted=False, is_authenticated=False, authentication=none, data="Support Chat"
- **Merchant Charges**: from="Merchant", to="Merchant Payment API", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Card Data"
- **Admin Panel**: from="Bank Admin", to="VulnBank Web App", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Account Data"
- **Web App to Database**: from="VulnBank Web App", to="PostgreSQL Database", protocol=PostgreSQL, is_encrypted=False, is_authenticated=True, authentication=credentials, data="Account Data"
- **GraphQL to Database**: from="GraphQL Analytics API", to="PostgreSQL Database", protocol=PostgreSQL, is_encrypted=False, is_authenticated=True, authentication=credentials, data="Account Data"
- **Merchant API to Database**: from="Merchant Payment API", to="PostgreSQL Database", protocol=PostgreSQL, is_encrypted=False, is_authenticated=True, authentication=credentials, data="Card Data"
- **Agent to Database**: from="AI Support Agent", to="PostgreSQL Database", protocol=PostgreSQL, is_encrypted=False, is_authenticated=True, authentication=credentials, data="Account Data"
- **Agent to LLM**: from="AI Support Agent", to="DeepSeek API", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=token, data="Support Chat"
- **Store Profile Picture**: from="VulnBank Web App", to="Uploads Volume", protocol=File, is_encrypted=False, is_authenticated=False, authentication=none, data="Profile Pictures"
- **URL Image Import**: from="VulnBank Web App", to="Remote Image Host", protocol=HTTP, is_encrypted=False, is_authenticated=False, authentication=none, data="Profile Pictures", description="The web app fetches the image at the URL the customer gives"
