# DevSecOps Copilot

A React, TypeScript, and Node.js dashboard prototype for live GitHub repository/security data and demo Azure DevOps data.

## Table of Contents

- [Run locally](#run-locally)
- [Container deployment](#container-deployment)
- [GitHub token permissions](#github-token-permissions)
- [Data and behavior](#data-and-behavior)
- [Token handling](#token-handling)
- [Checks](#checks)
- [Contributing](#contributing)
- [License](#license)

## Run locally

```bash
npm install
npm run dev
```

Copy `.env.example` to `.env` and configure Gmail before testing password recovery. In the Google Account security settings, enable 2-Step Verification and create an App Password for this application. Use that 16-character App Password as `SMTP_PASSWORD`; Gmail will not accept your normal account password for SMTP. Set `SMTP_USER` and the address in `SMTP_FROM` to your Gmail address. Keep the App Password and `RESET_PIN_SECRET` only in the ignored `.env` file. Restart `npm run dev` after editing it. Open `http://127.0.0.1:5173` to create an account with a username, password, and recovery email. Accounts persist in the local SQLite database at `data/accounts.sqlite`; passwords are stored as salted scrypt hashes.

Only usernames with an account already created in this app can sign in. Provider PATs connect GitHub or Azure DevOps to an already signed-in account; a provider token alone cannot create a DevSecOps Copilot login session.

For local Microsoft sign-in, register a Microsoft Entra application as a **Web** app with the redirect URI `http://127.0.0.1:3001/api/auth/entra/callback`. Add delegated Microsoft Graph `User.Read` permission and create a client secret. Put `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, and `ENTRA_CLIENT_SECRET` in the ignored `.env` file; optionally set `ENTRA_REDIRECT_URI` and `APP_ORIGIN` if using different local ports. Local development uses the backend authorization-code flow with PKCE. In Azure, the production sign-in uses App Service Authentication with the `/.auth/login/aad` route; register `https://<app-host>/.auth/login/aad/callback` and configure the client secret through App Service settings. The production enterprise app requires assignment and grants access only to the `SG-DevOpsCopilot` security group. Do not expose client secrets in frontend code or commit them.

For password recovery, choose **Forgot password?**, enter the account email, and use the emailed 4-digit PIN with a new password. The PIN expires after 10 minutes, can be attempted five times, and is stored only as a keyed hash. Gmail uses `smtp.gmail.com`, port `587`, and `SMTP_SECURE=false` (STARTTLS is negotiated by Nodemailer). Set a random `RESET_PIN_SECRET` with at least 32 characters. SMTP credentials and reset secrets belong only in the ignored `.env` file.

To connect GitHub, select **GitHub** under **Connected Sources**, paste a GitHub personal access token into the masked input, then choose **Verify and connect**. The backend verifies the token with GitHub and loads the profile, repositories, alerts, and pull requests.

To connect Azure DevOps, select **Azure DevOps** under **Connected Sources**, enter the organization name and a personal access token, then choose **Verify and connect**. The backend verifies organization access, loads Azure projects, Git repositories, and active pull requests, then displays them alongside GitHub data. Azure PATs are sent only to the backend and kept in the in-memory server session.

To publish code quality from SonarCloud, select **SonarCloud** under **Connected Sources** and enter the SonarCloud organization key, project key, and a user token that can browse the project. The backend validates access, stores the token encrypted, and displays the latest quality gate, bugs, vulnerabilities, code smells, coverage, and duplication metrics. This dashboard reads the latest SonarCloud analysis; it does not check out or scan source code itself. Connect SonarCloud before generating a workflow to include SonarScanner analysis steps. For GitHub Actions, add the token as the repository secret `SONAR_TOKEN`. For Azure Pipelines, create a SonarCloud service connection named `SonarCloud` and authorize it for the generated pipeline. The CI scan publishes new results to SonarCloud, and the dashboard refreshes them on demand or through auto-sync.

In **AI Agent**, connect an Azure subscription separately to load live Azure Resource Manager inventory. Provide the tenant ID, application (client) ID, subscription ID, and client secret for an Entra ID service principal. Assign the service principal **Reader** access on the subscription so the app can list the subscription and its resources. The client secret is sent only to the backend and stored encrypted in the local SQLite database using the provider-token key; it is not returned to the browser. The AI Deployment form then uses the connected subscription's actual resource groups and matching Virtual Machine, App Service, Container Apps, or AKS resources. Resource inventory can be refreshed manually or with the five-minute auto-sync setting. This integration reads inventory only; generated pipelines still require their own Azure deployment credentials and do not deploy resources from this dashboard.

## Container deployment

The multi-stage `Dockerfile` builds the Vite frontend and runs it with the Node API on port `8080`. For a local image, use `docker build -t devsecops-copilot:latest .` and run the container with port `8080` published. The image excludes `.env`, local SQLite data, and provider encryption keys. Supply secrets as runtime environment variables, never as Docker build arguments or image layers.

For Azure App Service, build and push the image with `az acr build --registry <registry-name> --image devsecops-copilot:<tag> .`. Give the App Service managed identity the registry's **AcrPull** role, configure App Service to use that identity for image pulls, and set `WEBSITES_PORT=8080`, `PORT=8080`, and `WEBSITES_ENABLE_APP_SERVICE_STORAGE=true`. The application database and provider key default to `/home/data`; retain that path on persistent App Service storage and keep `PROVIDER_TOKEN_ENCRYPTION_KEY` stable across restarts if using an external key. Enter SMTP and Microsoft Entra secrets in App Service application settings. Production access is restricted by requiring assignment to the `SG-DevOpsCopilot` Entra group; maintain the group assignment on the enterprise application when deploying to another App Service.

The configured Azure deployment targets are the `devopscopilotacr` registry (`devopscopilotacr-dvfgdkabhecca6gu.azurecr.io`) and the `devopscopilot` App Service in resource group `az-copilotAgent`. Use these targets for subsequent container builds and deployments unless the deployment owner selects a different environment.

### GitHub Actions deployment

The workflow at `.github/workflows/main.yml` runs lint and the production app build, then builds an image in ACR for each push to `main` and deploys the commit-SHA tag to `devopscopilot`. It also supports manual runs from the GitHub Actions tab. Authentication uses GitHub OIDC; no Azure client secret or publish profile is stored in GitHub.

The workflow uses the non-secret Entra application, tenant, and subscription IDs declared in its `env` section; it does not need Azure client-ID secrets or a publish profile. Its dedicated Entra application has a federated credential with issuer `https://token.actions.githubusercontent.com`, subject `repo:upendradelphi12@64414343/DevOpsCopilot@1489268375:ref:refs/heads/main`, and audience `api://AzureADTokenExchange`. Grant that service principal `AcrPush` and `Container Registry Tasks Contributor` at the ACR scope, and `Website Contributor` at the `devopscopilot` App Service scope. The App Service's separate managed identity retains `AcrPull` for runtime image pulls.

For production Easy Auth, the Entra app registration must have **ID tokens** enabled under **Authentication > Implicit grant and hybrid flows** (`web.implicitGrantSettings.enableIdTokenIssuance=true`). Access-token issuance can remain disabled; App Service uses the hybrid `code id_token` response.

## GitHub token permissions

Prefer a fine-grained personal access token restricted to the repositories you want to monitor. Grant repository metadata read access and these repository permissions as needed:

- Code scanning alerts: read
- Dependabot alerts: read
- Secret scanning alerts: read
- Pull requests: read, to list open PRs
- Pull requests: write, only if you want to approve PRs or request changes from this portal

Some security features require an eligible GitHub plan and to be enabled on each repository. If a feature or permission is unavailable, the dashboard reports it instead of treating the missing response as zero risk. A token must also have access to the private repositories you expect to see.

For Azure DevOps, create a PAT for the selected organization. Grant **Project and Team: Read** and **Code: Read** to list projects, repositories, and pull requests. Grant **Code: Read & write** only if you want to cast approve/request-changes votes. Pull request votes are submitted as the PAT owner's reviewer vote; Azure does not post a GitHub-style review comment.

## Data and behavior

- Repository inventory is fetched live from `GET /user/repos`.
- Security alerts and open pull requests are fetched for up to the 25 most recently updated, non-archived repositories on each sync. The **Sync GitHub** button refreshes the data.
- Findings include code scanning, Dependabot, and secret scanning alerts returned by GitHub.
- Pull request approval and request-changes buttons submit reviews to GitHub. They require Pull requests: write permission; GitHub's response is shown if the token lacks permission or the action is not allowed.
- GitHub does not provide a code-quality grade or the displayed security score model through these endpoints, so those demo metrics are not represented as live measurements after connecting.
- Azure project and repository inventory plus active pull requests are live after the PAT is connected. Azure security-alert ingestion is not implemented yet; GitHub remains the live source for code scanning, Dependabot, and secret-scanning alerts.
- Manual GitHub or Azure DevOps syncs add a notification under the bell with the completed repository/pull-request counts or an error. Opening the notification center marks entries read; individual notifications or all notifications can be dismissed. Background five-minute auto-sync does not generate repeated notifications.
- GitHub check-run/status results are not loaded yet, so PR checks are explicitly shown as unavailable rather than passed.

## Token handling

Enter each provider PAT once after signing in. The backend encrypts it with AES-256-GCM and stores it in the local SQLite database, associated with the registered account. On a later sign-in, the provider connection is restored automatically; disconnecting that provider removes its saved token. Tokens are never written to browser storage or logs. The encryption key is generated locally at `data/provider-token.key` (or supplied via `PROVIDER_TOKEN_ENCRYPTION_KEY`) and is ignored by Git along with the database. Keep both files private and back them up together; losing the key makes saved PATs unreadable. The browser receives only a random HTTP-only, SameSite session cookie, and active sessions remain in memory until expiry or server restart. Do not expose this development server to the network. Production deployments should supply a dedicated secret-manager key, HTTPS, rate limiting, durable secure session storage, and operational hardening.

## Checks

```bash
npm run lint
npm run build
```

## Contributing

We welcome contributions to DevSecOps Copilot! If you would like to contribute, please follow these steps:

1. Fork the repository.
2. Create a new branch for your feature or bug fix.
3. Make your changes and commit them with clear messages.
4. Push your branch to your forked repository.
5. Open a pull request detailing your changes.

Please ensure that your code adheres to the project's coding standards and includes appropriate tests.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
