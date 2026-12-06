<!--
Sources:
- INE Labs, AzureGoat, "A Damn Vulnerable Azure Infrastructure", https://github.com/ine-labs/AzureGoat
  (README, modules/module-1/main.tf at b970459 of 2024-10-30: 36 Terraform resources,
  two Azure Function apps with anonymous HTTP triggers, CosmosDB, storage account with
  prod/dev/vm containers, dev VM with a user-assigned identity, automation account and runbook)
- Adamov, Fucci, Jedrzejewski, Britto, Saini, "Validating Threat Modeling Results with the Help
  of Vulnerable Test Applications", arXiv 2605.23695 (22 May 2026), Table II (7 vulnerabilities)
- Ground truth: tooling/eval/fixtures/web_apps/azuregoat/ground_truth.yaml
This model describes the deployed architecture and its configuration as read from the
Terraform and the application code layout. The attack manuals and the vulnerability list
were not used to write it, so that it can serve as a benchmark.
-->

# System Model: AzureGoat module 1 (serverless blog on Azure)

## Description
Serverless blog application deployed on Azure by Terraform. A React front end is served by
an Azure Function app; it calls a Python Function app that implements the blog API
(register, login, password reset and change, posts, search, user administration, profile,
image import from a URL). Users, posts and sessions are stored in an Azure CosmosDB account.
Images and application files are stored in an Azure Storage account with prod, dev and vm
containers. A development Linux VM with a public IP is reachable over SSH and runs with a
user-assigned managed identity. An Azure Automation account with its own managed identity
runs a runbook that manages the VMs of the resource group.

Its expected vulnerabilities are in tooling/eval/fixtures/web_apps (`python -m tooling.eval.webapp_benchmark`).

## Boundaries
- **Internet**: isTrusted=False, type=network-on-prem, color=lightcoral, traversal_difficulty=low, description="Blog readers, authors and attackers on the internet"
- **Azure Resource Group**: isTrusted=True, type=network-cloud-provider, color=lightblue, traversal_difficulty=medium, description="Resource group holding the function apps, CosmosDB, storage account, VM and automation account"

## Actors
- **Blog User**: boundary="Internet", authenticity=credentials, isTrusted=False, description="Registered reader or author using the blog in a browser"
- **Blog Admin**: boundary="Internet", authenticity=credentials, isTrusted=True, description="Blog administrator who manages users and posts from the dashboard"
- **Developer**: boundary="Internet", authenticity=credentials, isTrusted=True, description="Developer who connects to the development VM over SSH"

## Servers
- **Frontend Function App**:
  boundary="Azure Resource Group",
  type=faas,
  machine=serverless,
  internet_facing=True,
  description="Azure Function app (Node.js HTTP trigger, anonymous auth level, route /{*page}) serving the React single-page blog",
  businessValue="Public face of the blog"
- **Blog API Function App**:
  boundary="Azure Resource Group",
  type=faas,
  machine=serverless,
  internet_facing=True,
  credentials_stored=True,
  description="Azure Function app (Python HTTP trigger, anonymous auth level, route /{*path}) implementing register, login, reset-password, change-password, list-posts, save-post, save-content, search-author, get-users, delete-user, ban-user, change-auth, change-profile and get-dashboard; it can fetch a post image from a URL given by the author; its application settings hold the CosmosDB and storage connection strings",
  businessValue="All blog logic and user management"
- **CosmosDB**:
  boundary="Azure Resource Group",
  type=database,
  machine=saas,
  database_type=nosql,
  credentials_stored=True,
  confidentiality=high,
  description="Azure CosmosDB account storing blog users (with password hashes, roles and authentication level), posts and sessions; reached with a connection string",
  businessValue="System of record for users and content"
- **Storage Account**:
  boundary="Azure Resource Group",
  type=object-storage,
  machine=saas,
  confidentiality=high,
  description="Azure Storage account with prod, dev and vm blob containers holding post images, the front-end logo, application files and VM configuration files; the front end links to blobs by URL",
  businessValue="Media and configuration store"
- **Development VM**:
  boundary="Azure Resource Group",
  type=server,
  machine=virtual,
  internet_facing=True,
  credentials_stored=True,
  description="Ubuntu VM with a public IP and a network security group allowing SSH, running with a user-assigned managed identity that has a role on the resource group",
  businessValue="Developer workstation in the cloud"
- **Automation Account**:
  boundary="Azure Resource Group",
  type=scheduler,
  machine=saas,
  credentials_stored=True,
  description="Azure Automation account dev-automation-account-test with a system identity holding a role on the resource group; runs the Get-AzureVM PowerShell runbook",
  businessValue="Automated VM management"
- **Azure Resource Manager**:
  boundary="Azure Resource Group",
  type=iam,
  machine=saas,
  description="Azure control plane and role assignments of the resource group (managed identities, role assignments)",
  businessValue="Control over every resource of the group"

## Data
- **Blog Credentials**: classification=SECRET, isPassword=True, credentialsLife=LONG, description="Blog user passwords, password reset requests and session tokens"
- **Blog Posts**: classification=PUBLIC, description="Posts, comments and author profiles"
- **User Records**: classification=RESTRICTED, isPII=True, description="User accounts with e-mail, role and authentication level"
- **Connection Strings**: classification=SECRET, isPassword=True, credentialsLife=MANUAL, description="CosmosDB and storage account connection strings in the function app settings"
- **VM SSH Key**: classification=SECRET, isPassword=True, credentialsLife=MANUAL, description="Private key and SSH configuration of the development VM"
- **Managed Identity Token**: classification=SECRET, credentialsLife=SHORT, description="Azure AD tokens obtained by the VM and automation managed identities"

## Dataflows
- **Load Blog**: from="Blog User", to="Frontend Function App", protocol=HTTPS, is_encrypted=True, is_authenticated=False, authentication=none, data="Blog Posts"
- **Blog API Calls**: from="Blog User", to="Blog API Function App", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=token, data="Blog Credentials", description="Register, login, password reset and change, post creation with image URL, search and profile calls"
- **Admin API Calls**: from="Blog Admin", to="Blog API Function App", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=token, data="User Records", description="User listing, ban, delete and authentication level changes"
- **Front End to API**: from="Frontend Function App", to="Blog API Function App", protocol=HTTPS, is_encrypted=True, is_authenticated=False, authentication=none, data="Blog Posts"
- **API to CosmosDB**: from="Blog API Function App", to="CosmosDB", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=credentials, data="User Records", description="Queries and updates with the account connection string"
- **API to Storage**: from="Blog API Function App", to="Storage Account", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=credentials, data="Blog Posts"
- **Browser to Storage**: from="Blog User", to="Storage Account", protocol=HTTPS, is_encrypted=True, is_authenticated=False, authentication=none, readonly=True, data="Blog Posts", description="Images and logo loaded straight from blob URLs"
- **Developer SSH**: from="Developer", to="Development VM", protocol=SSH, is_encrypted=True, is_authenticated=True, authentication=credentials, data="VM SSH Key"
- **VM Managed Identity**: from="Development VM", to="Azure Resource Manager", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=token, data="Managed Identity Token"
- **Runbook Execution**: from="Automation Account", to="Azure Resource Manager", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=token, data="Managed Identity Token"
- **VM Manages Runbook**: from="Development VM", to="Automation Account", protocol=HTTPS, is_encrypted=True, is_authenticated=True, authentication=token, data="Managed Identity Token", description="The VM identity can read and update the automation account"
