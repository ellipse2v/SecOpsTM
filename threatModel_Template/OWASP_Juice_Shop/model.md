<!--
Sources:
- OWASP Juice Shop v20.5.0 (MIT licence), https://github.com/juice-shop/juice-shop
  (server.ts routes, package.json dependencies, Dockerfile, config/default.yml, routes/chat.ts,
  routes/b2bOrder.ts, routes/nftMint.ts, routes/profileImageUrlUpload.ts)
- Ground truth: tooling/eval/fixtures/web_apps/juiceshop/ground_truth.yaml
  (data/static/challenges.yml of the same version)
This model describes the architecture, the features and the deployment as read from the
routes, the dependencies and the Dockerfile; the challenge list was not used to write it. It
was a held-out case on its first run (2026-12-10); rules were then written for the families it
showed missing, so it is now a training case.
-->

# System Model: OWASP Juice Shop

## Description
Online juice shop written in TypeScript: an Angular single-page application served by a
Node.js Express server, shipped as one distroless Docker container listening on port 3000.
Customers register (email and password, security question and answer), log in with a password,
with Google OAuth or with a passkey, can enable TOTP two-factor authentication, browse and
search products, keep a basket, apply coupons, pay with stored cards or a digital wallet,
order with a delivery address, track orders, write product reviews and customer feedback
(protected by a CAPTCHA), file complaints with an attached file (PDF or ZIP, XML and YAML are
parsed), upload or import from a URL a profile image, post photos to a photo wall, buy a deluxe
membership, request a GDPR data export or erasure and chat with a product assistant chatbot.
The server exposes REST endpoints under /rest and generic CRUD endpoints generated from the
Sequelize models under /api (finale-rest), Swagger UI at /api-docs, a Prometheus /metrics
endpoint, a public document directory under /ftp, server-rendered legacy pages (Pug and
Handlebars), a promotion video page with subtitles and a code-review training area under
/snippets. Accounting staff see all orders and update stock quantities; administrators use an
admin section. Business partners place bulk orders through the B2B API, whose order lines are
evaluated in a Node.js vm sandbox. A Web3 area lets customers connect an Ethereum wallet on the
Sepolia test network, mint and verify NFTs. Sessions are JWTs signed by the server (RS256) and
kept by the browser in local storage and a cookie.

Its expected vulnerabilities are in tooling/eval/fixtures/web_apps (`python -m tooling.eval.webapp_benchmark`).

## Boundaries
- **Internet**: isTrusted=False, type=network-on-prem, color=lightcoral, traversal_difficulty=low, description="Customers, partners, staff and attackers on the internet"
- **Container**: isTrusted=True, type=execution-environment, color=lightblue, traversal_difficulty=medium, description="Single Docker container running the Node.js process and its local data"
- **Third Parties**: isTrusted=False, type=network-cloud-provider, color=lightgray, line_style=dashed, description="Identity provider, LLM endpoint and Ethereum node provider"

## Actors
- **Customer**: boundary="Internet", authenticity=credentials, isTrusted=False, description="Shop customer using the single-page application in a browser"
- **B2B Partner**: boundary="Internet", authenticity=credentials, isTrusted=False, description="Business customer sending bulk orders to the B2B API with a customer JWT"
- **Accountant**: boundary="Internet", authenticity=credentials, isTrusted=True, description="Staff account with the accounting role: all orders, delivery status, stock quantities"
- **Shop Admin**: boundary="Internet", authenticity=credentials, isTrusted=True, description="Staff account with the admin role using the administration section"

## Servers
- **Customer Browser**:
  boundary="Internet",
  type=client-browser,
  description="Angular single-page application; keeps the JWT in local storage and a cookie, renders product data, reviews, feedback and search results, connects an Ethereum wallet",
  businessValue="Customer user interface"
- **Juice Shop Server**:
  boundary="Container",
  type=web-server,
  machine=container,
  internet_facing=True,
  credentials_stored=True,
  description="Express 4 server on port 3000: login, registration, password change and reset by security question, TOTP 2FA, passkeys, Google OAuth login, products and search, baskets, coupons, checkout, wallet, cards, addresses, deliveries, order tracking, reviews and likes, feedback with CAPTCHA, complaints with file upload (ZIP extraction, XML and YAML parsing), profile page and profile image upload or import from URL, photo wall, deluxe membership, data export and erasure, redirects, promotion video, generic CRUD /api endpoints, Swagger UI, /metrics, directory listings of /ftp, /support/logs and /encryptionkeys, legacy Pug and Handlebars pages; signs JWTs with an RSA key",
  businessValue="Core shop logic and all customer data"
- **B2B Order API**:
  boundary="Container",
  type=api-gateway,
  machine=container,
  internet_facing=True,
  description="Endpoint /b2b/v2/orders of the same server: receives JSON order lines from partners and evaluates them with notevil inside a Node.js vm context with a 2 s timeout",
  businessValue="Bulk orders from business customers"
- **Chatbot**:
  boundary="Container",
  type=llm-app,
  machine=container,
  internet_facing=True,
  description="Endpoint /rest/chat: builds a prompt from a system prompt with a coupon policy and the user message, calls an OpenAI-compatible LLM endpoint with tools that read products, the user's profile and reviews, and can issue coupon codes",
  businessValue="Product assistance and promotions"
- **SQLite Database**:
  boundary="Container",
  type=database,
  machine=container,
  database_type=sql,
  credentials_stored=True,
  confidentiality=critical,
  integrity=high,
  description="SQLite file accessed through Sequelize and raw queries: users (email, password hash, role, deluxe token, TOTP secret, profile image), security answers, products, baskets, cards, addresses, wallets, feedback, complaints, privacy requests, passkey credentials",
  businessValue="System of record for accounts, orders and payments"
- **MarsDB Document Store**:
  boundary="Container",
  type=database,
  machine=container,
  database_type=nosql,
  description="In-memory MongoDB-compatible store (MarsDB) holding product reviews and orders",
  businessValue="Reviews and order history"
- **Public File Directory**:
  boundary="Container",
  type=file-server,
  machine=container,
  internet_facing=True,
  description="ftp/ folder served with a directory listing under /ftp: legal and business documents, coupon lists, packaged files, quarantine folder",
  businessValue="Documents published to customers"
- **Server File System**:
  boundary="Container",
  type=file-server,
  machine=container,
  description="Application files of the container: access logs (served under /support/logs), encryption keys folder (served under /encryptionkeys), infrastructure files folder (served under /infrastructure), uploaded profile images and photo wall images, i18n files",
  businessValue="Logs, keys and user media"
- **Google OAuth**:
  boundary="Third Parties",
  type=auth-server,
  machine=saas,
  auth_protocol=oauth,
  description="Google OAuth 2.0 implicit flow; the application creates or logs in a local account for the returned email",
  businessValue="Federated login"
- **LLM Endpoint**:
  boundary="Third Parties",
  type=default,
  machine=saas,
  description="OpenAI-compatible chat completion API (Ollama on localhost:11434 by default, model configurable)",
  businessValue="Answers for the chatbot"
- **Ethereum Node Provider**:
  boundary="Third Parties",
  type=default,
  machine=saas,
  description="Alchemy WebSocket endpoint for the Sepolia test network, used to watch NFT mint and wallet contract events",
  businessValue="Web3 features"
- **Remote Image Host**:
  boundary="Internet",
  type=default,
  machine=saas,
  description="Any web server whose URL a customer gives for a profile image import",
  businessValue="None, outside the shop"

## Data
- **Customer Credentials**: classification=SECRET, isPassword=True, credentialsLife=LONG, description="Emails, passwords, security answers, TOTP secrets, passkey credentials"
- **JWT Tokens**: classification=SECRET, credentialsLife=LONG, description="RS256 bearer tokens with the user record"
- **Customer Data**: classification=RESTRICTED, isPII=True, description="Profiles, addresses, orders, baskets, reviews, complaints, data exports"
- **Payment Data**: classification=SECRET, isPII=True, isConfidentialityCritical=True, description="Stored card numbers, wallet balance, deluxe membership payments, coupons"
- **Uploaded Files**: classification=PUBLIC, description="Complaint attachments (PDF, ZIP, XML, YAML), profile images, photo wall images"
- **B2B Orders**: classification=RESTRICTED, isIntegrityCritical=True, description="Partner order lines"
- **Chat Messages**: classification=RESTRICTED, isPII=True, description="User messages, prompts with user data, model answers, coupon codes"
- **Shop Documents**: classification=INTERNAL, description="Files of the ftp folder"
- **Server Logs and Keys**: classification=SECRET, description="Access logs, encryption keys, infrastructure files"

## Dataflows
- **Browse Shop**: from="Customer", to="Customer Browser", protocol=HTTPS, is_encrypted=True, is_authenticated=False, authentication=none
- **Shop API Calls**: from="Customer Browser", to="Juice Shop Server", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Customer Credentials", description="REST and /api calls: login, registration, password reset, 2FA, passkeys, basket, checkout, wallet, reviews, feedback, profile, data export"
- **File Uploads**: from="Customer Browser", to="Juice Shop Server", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Uploaded Files", description="Complaint files, profile image file or URL, photo wall images"
- **Chat Requests**: from="Customer Browser", to="Chatbot", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Chat Messages"
- **OAuth Login**: from="Customer Browser", to="Google OAuth", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=token, data="JWT Tokens"
- **Wallet Calls**: from="Customer Browser", to="Ethereum Node Provider", protocol=HTTPS, is_encrypted=True, is_authenticated=False, authentication=none, data="Payment Data", description="Wallet connection and NFT transactions from the browser"
- **B2B Order Calls**: from="B2B Partner", to="B2B Order API", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="B2B Orders"
- **Accounting Calls**: from="Accountant", to="Juice Shop Server", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Customer Data"
- **Admin Calls**: from="Shop Admin", to="Juice Shop Server", protocol=HTTP, is_encrypted=False, is_authenticated=True, authentication=token, data="Customer Data"
- **Server to SQLite**: from="Juice Shop Server", to="SQLite Database", protocol=File, is_encrypted=False, is_authenticated=False, authentication=none, data="Customer Data"
- **Server to MarsDB**: from="Juice Shop Server", to="MarsDB Document Store", protocol=In-process, is_encrypted=False, is_authenticated=False, authentication=none, data="Customer Data"
- **Chatbot to SQLite**: from="Chatbot", to="SQLite Database", protocol=File, is_encrypted=False, is_authenticated=False, authentication=none, data="Customer Data"
- **Chatbot to MarsDB**: from="Chatbot", to="MarsDB Document Store", protocol=In-process, is_encrypted=False, is_authenticated=False, authentication=none, data="Customer Data"
- **Chatbot to LLM**: from="Chatbot", to="LLM Endpoint", protocol=HTTP, is_encrypted=False, is_authenticated=False, authentication=none, data="Chat Messages"
- **Serve Public Files**: from="Juice Shop Server", to="Public File Directory", protocol=File, is_encrypted=False, is_authenticated=False, authentication=none, data="Shop Documents"
- **Server File Access**: from="Juice Shop Server", to="Server File System", protocol=File, is_encrypted=False, is_authenticated=False, authentication=none, data="Server Logs and Keys"
- **Store Uploads**: from="Juice Shop Server", to="Server File System", protocol=File, is_encrypted=False, is_authenticated=False, authentication=none, data="Uploaded Files"
- **Watch Contracts**: from="Juice Shop Server", to="Ethereum Node Provider", protocol=WSS, is_encrypted=True, is_authenticated=True, authentication=token, data="Payment Data"
- **Profile Image Import**: from="Juice Shop Server", to="Remote Image Host", protocol=HTTP, is_encrypted=False, is_authenticated=False, authentication=none, data="Uploaded Files", description="The server fetches the image at the URL the customer gives"
