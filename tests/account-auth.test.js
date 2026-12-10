import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { spawn } from 'node:child_process'
import { mkdtemp, rm } from 'node:fs/promises'
import http from 'node:http'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

let smtpServer
let azureMockServer
let apiProcess
let temporaryDirectory
let apiPort
let smtpPort
let azureMockPort
const deliveredMessages = []

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject)
      resolve(server.address().port)
    })
  })
}

function createMockSmtp() {
  return net.createServer((socket) => {
    socket.setEncoding('utf8')
    socket.write('220 local test mail server\r\n')
    let buffer = ''
    let inMessage = false
    let authStep = 0
    const message = []

    socket.on('data', (chunk) => {
      buffer += chunk
      let boundary = buffer.indexOf('\r\n')
      while (boundary >= 0) {
        const line = buffer.slice(0, boundary)
        buffer = buffer.slice(boundary + 2)
        if (inMessage) {
          if (line === '.') {
            inMessage = false
            deliveredMessages.push(message.join('\n'))
            message.length = 0
            socket.write('250 queued\r\n')
          } else {
            message.push(line.startsWith('..') ? line.slice(1) : line)
          }
        } else if (/^(EHLO|HELO)\b/i.test(line)) {
          socket.write('250-local test mail server\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 1000000\r\n')
        } else if (/^AUTH LOGIN\b/i.test(line)) {
          socket.write('334 VXNlcm5hbWU6\r\n')
          authStep = 1
        } else if (/^AUTH PLAIN\s+\S+/i.test(line)) {
          socket.write('235 authenticated\r\n')
        } else if (/^AUTH PLAIN/i.test(line)) {
          socket.write('334 \r\n')
          authStep = 3
        } else if (authStep === 1) {
          socket.write('334 UGFzc3dvcmQ6\r\n')
          authStep = 2
        } else if (authStep === 2 || authStep === 3) {
          socket.write('235 authenticated\r\n')
          authStep = 0
        } else if (/^(MAIL FROM|RCPT TO|RSET)\b/i.test(line)) {
          socket.write('250 accepted\r\n')
        } else if (/^DATA\b/i.test(line)) {
          inMessage = true
          socket.write('354 send message\r\n')
        } else if (/^QUIT\b/i.test(line)) {
          socket.write('221 closing connection\r\n')
          socket.end()
        } else {
          socket.write('250 ok\r\n')
        }
        boundary = buffer.indexOf('\r\n')
      }
    })
  })
}

function sendJson(response, status, value) {
  response.writeHead(status, { 'Content-Type': 'application/json' })
  response.end(JSON.stringify(value))
}

function createAzureMock() {
  return http.createServer(async (request, response) => {
    const url = new URL(request.url, 'http://localhost')
    const authorization = request.headers.authorization || ''
    if (url.pathname.startsWith('/api/')) {
      if (authorization !== `Basic ${Buffer.from('synthetic-sonarcloud-token:').toString('base64')}`) {
        sendJson(response, 401, { errors: [{ msg: 'Unauthorized' }] })
        return
      }
      if (url.pathname === '/api/qualitygates/project_status') {
        sendJson(response, 200, { projectStatus: { status: 'OK', conditions: [{ metricKey: 'coverage', status: 'OK', actualValue: '88.4' }] } })
        return
      }
      if (url.pathname === '/api/measures/component') {
        sendJson(response, 200, { component: { key: 'demo-org_demo-project', name: 'Demo Project', analysisDate: '2026-11-04T12:00:00+0000', measures: [
          { metric: 'bugs', value: '2' },
          { metric: 'vulnerabilities', value: '1' },
          { metric: 'code_smells', value: '17' },
          { metric: 'coverage', value: '88.4' },
          { metric: 'duplicated_lines_density', value: '2.1' },
          { metric: 'ncloc', value: '2450' },
          { metric: 'reliability_rating', value: '2' },
          { metric: 'security_rating', value: '1' },
          { metric: 'sqale_rating', value: '1' },
        ] } })
        return
      }
    }
    if (url.pathname === '/test-tenant/oauth2/v2.0/token') {
      let formBody = ''
      request.setEncoding('utf8')
      for await (const chunk of request) formBody += chunk
      if (new URLSearchParams(formBody).get('client_secret') === 'synthetic-invalid-client-secret') {
        sendJson(response, 401, { error: 'invalid_client', error_description: 'AADSTS7000215: Invalid client secret is provided.' })
        return
      }
      sendJson(response, 200, { access_token: 'synthetic-azure-arm-access-token' })
      return
    }
    if (authorization === 'Bearer synthetic-azure-arm-access-token' && url.pathname === '/subscriptions/11111111-1111-4111-8111-111111111111') {
      sendJson(response, 200, { subscriptionId: '11111111-1111-4111-8111-111111111111', displayName: 'Production Azure' })
      return
    }
    if (authorization === 'Bearer synthetic-azure-arm-access-token' && url.pathname === '/subscriptions/11111111-1111-4111-8111-111111111111/resources') {
      sendJson(response, 200, { value: [
        { id: '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-app-prod/providers/Microsoft.Web/sites/payments-api', name: 'payments-api', type: 'Microsoft.Web/sites', resourceGroup: 'rg-app-prod', location: 'eastus' },
        { id: '/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-app-prod/providers/Microsoft.ContainerService/managedClusters/aks-prod', name: 'aks-prod', type: 'Microsoft.ContainerService/managedClusters', resourceGroup: 'rg-app-prod', location: 'eastus' },
      ] })
      return
    }
    if (url.pathname.startsWith('/test-org/')) {
      const auth = Buffer.from(authorization.replace(/^Basic\s+/i, ''), 'base64').toString()
      if (auth !== ':synthetic-azure-pat-token') {
        sendJson(response, 401, { message: 'Unauthorized' })
        return
      }
    } else if (authorization !== 'Bearer ghp_syntheticgithubpatvalue123456') {
      sendJson(response, 401, { message: 'Unauthorized' })
      return
    }
    if (url.pathname === '/user') {
      sendJson(response, 200, { id: 88, login: 'connected-github', name: 'Connected GitHub' })
      return
    }
    if (url.pathname === '/user/repos') {
      sendJson(response, 200, [{ id: 99, name: 'smoke-repo', full_name: 'connected-github/smoke-repo', owner: { login: 'connected-github' }, html_url: 'https://github.com/connected-github/smoke-repo', private: true, language: 'TypeScript', updated_at: '2026-11-03T08:00:00Z', default_branch: 'main', archived: false }])
      return
    }
    if (url.pathname === '/repos/connected-github/smoke-repo/actions/runs') {
      sendJson(response, 200, { total_count: 1, workflow_runs: [{ id: 713, name: 'CodeQIL Analysis', path: '.github/workflows/codeqil.yml', status: 'completed', conclusion: 'success', head_branch: 'main', head_sha: 'abcdef0123456789', html_url: 'https://github.com/connected-github/smoke-repo/actions/runs/713', updated_at: '2026-11-04T12:00:00Z' }] })
      return
    }
    if (url.pathname === '/repos/connected-github/smoke-repo/code-scanning/alerts') {
      sendJson(response, 200, [{ number: 42, html_url: 'https://github.com/connected-github/smoke-repo/security/code-scanning/42', created_at: '2026-11-04T11:00:00Z', tool: { name: 'CodeQL' }, rule: { id: 'js/sql-injection', description: 'SQL injection risk', security_severity_level: 'high' }, most_recent_instance: { message: { text: 'User input reaches a SQL query.' }, location: { path: 'src/db.ts', start_line: 18 } } }])
      return
    }
    if (/^\/repos\/connected-github\/smoke-repo\/(dependabot|secret-scanning)\/alerts$/.test(url.pathname)) {
      sendJson(response, 200, [])
      return
    }
    if (url.pathname === '/repos/connected-github/smoke-repo/pulls') {
      sendJson(response, 200, [
        { id: 901, number: 7, title: 'Persist GitHub connection', body: 'Keep provider details available for reviewers.', html_url: 'https://github.com/connected-github/smoke-repo/pull/7', user: { login: 'author', type: 'User' }, head: { ref: 'feature/persistence' }, created_at: '2026-11-03T08:00:00Z', draft: false },
        { id: 902, number: 8, title: 'Automated dependency update', body: 'Update a dependency.', html_url: 'https://github.com/connected-github/smoke-repo/pull/8', user: { login: 'dependabot[bot]', type: 'Bot' }, head: { ref: 'dependabot/npm_and_yarn/pkg-2' }, created_at: '2026-11-03T09:00:00Z', draft: false },
      ])
      return
    }
    if (url.pathname === '/repos/connected-github/smoke-repo/pulls/7/reviews') {
      if (request.method === 'GET') {
        sendJson(response, 200, [{ id: 888, user: { login: 'connected-github' }, state: 'APPROVED' }])
        return
      }
      if (request.method === 'POST') {
        sendJson(response, 422, { message: 'Pull request review already exists for this user.' })
        return
      }
    }
    if (request.method === 'PUT' && url.pathname === '/repos/connected-github/smoke-repo/pulls/7/reviews/888') {
      let body = ''
      request.setEncoding('utf8')
      request.on('data', (chunk) => { body += chunk })
      request.on('end', () => sendJson(response, 200, { id: 888, state: 'APPROVED', event: JSON.parse(body).event }))
      return
    }
    if (url.pathname === '/test-org/_apis/projects') {
      if (request.method === 'GET') {
        sendJson(response, 200, { count: 1, value: [{ id: '11111111-1111-4111-8111-111111111111', name: 'Platform', state: 'wellFormed' }] })
        return
      }
    }
    if (url.pathname === '/test-org/_apis/connectionData') {
      sendJson(response, 200, { authenticatedUser: { id: '33333333-3333-4333-8333-333333333333' } })
      return
    }
    if (url.pathname === '/test-org/Platform/_apis/git/repositories') {
      sendJson(response, 200, { value: [{ id: '22222222-2222-4222-8222-222222222222', name: 'azure-api', defaultBranch: 'refs/heads/main', webUrl: 'https://dev.azure.com/test-org/Platform/_git/azure-api', isDisabled: false }] })
      return
    }
    if (url.pathname === '/test-org/11111111-1111-4111-8111-111111111111/_apis/git/repositories/22222222-2222-4222-8222-222222222222/pullrequests') {
      sendJson(response, 200, { value: [
        { pullRequestId: 17, title: 'Add Azure endpoint', description: 'Expose the health endpoint for deployment checks.', status: 'active', sourceRefName: 'refs/heads/feature/endpoint', creationDate: '2026-11-03T08:00:00Z', createdBy: { displayName: 'Azure Dev' }, _links: { web: { href: 'https://dev.azure.com/test-org/Platform/_git/azure-api/pullrequest/17' } } },
        { pullRequestId: 18, title: 'Automated build update', description: 'Generated by build service.', status: 'active', sourceRefName: 'refs/heads/automation/update', creationDate: '2026-11-03T09:00:00Z', createdBy: { displayName: 'Project Build Service' }, _links: { web: { href: 'https://dev.azure.com/test-org/Platform/_git/azure-api/pullrequest/18' } } },
      ] })
      return
    }
    if (request.method === 'PUT' && url.pathname.endsWith('/reviewers/33333333-3333-4333-8333-333333333333')) {
      let body = ''
      request.setEncoding('utf8')
      request.on('data', (chunk) => { body += chunk })
      request.on('end', () => sendJson(response, 200, JSON.parse(body)))
      return
    }
    sendJson(response, 404, { message: `Unhandled mock path: ${url.pathname}` })
  })
}

function startApi() {
  apiProcess = spawn(process.execPath, ['server/api.js'], {
    cwd: process.cwd(),
    stdio: 'ignore',
    env: {
      ...process.env,
      API_PORT: String(apiPort),
      DATABASE_PATH: join(temporaryDirectory, 'accounts.sqlite'),
      SMTP_HOST: '127.0.0.1',
      SMTP_PORT: String(smtpPort),
      SMTP_SECURE: 'false',
      SMTP_USER: 'test-user',
      SMTP_PASSWORD: 'test-password',
      SMTP_FROM: 'DevSecOps Copilot <no-reply@example.test>',
      RESET_PIN_SECRET: 'test-reset-pin-secret-0123456789-abcdefgh',
      AZURE_DEVOPS_API_BASE_URL: `http://127.0.0.1:${azureMockPort}`,
      SONARCLOUD_API_BASE_URL: `http://127.0.0.1:${azureMockPort}`,
      AZURE_OAUTH_TOKEN_URL: `http://127.0.0.1:${azureMockPort}/test-tenant/oauth2/v2.0/token`,
      AZURE_RESOURCE_MANAGER_API_BASE_URL: `http://127.0.0.1:${azureMockPort}`,
      GITHUB_API_BASE_URL: `http://127.0.0.1:${azureMockPort}`,
      PROVIDER_TOKEN_KEY_PATH: join(temporaryDirectory, 'provider-token.key'),
      ENTRA_TENANT_ID: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      ENTRA_CLIENT_ID: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      ENTRA_CLIENT_SECRET: 'synthetic-entra-client-secret',
      ENTRA_REDIRECT_URI: `http://127.0.0.1:${apiPort}/api/auth/entra/callback`,
      APP_ORIGIN: 'http://127.0.0.1:5173',
    },
  })
}

async function waitForApi() {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      const response = await fetch(`http://127.0.0.1:${apiPort}/api/session`)
      if (response.ok) return
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 25))
    }
  }
  throw new Error('Test API did not start')
}

async function post(path, body, cookie) {
  return fetch(`http://127.0.0.1:${apiPort}${path}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: JSON.stringify(body),
  })
}

async function stopApi() {
  if (!apiProcess || apiProcess.exitCode !== null) return
  await new Promise((resolve) => {
    apiProcess.once('exit', resolve)
    apiProcess.kill()
  })
  apiProcess = null
}

test('accounts, email PIN reset, Azure DevOps PAT data, votes, and SQLite persistence', async () => {
  temporaryDirectory = await mkdtemp(join(tmpdir(), 'devsecops-auth-test-'))
  smtpServer = createMockSmtp()
  smtpPort = await listen(smtpServer)
  azureMockServer = createAzureMock()
  azureMockPort = await listen(azureMockServer)
  const portProbe = net.createServer()
  apiPort = await listen(portProbe)
  await new Promise((resolve, reject) => portProbe.close((error) => error ? reject(error) : resolve()))
  startApi()
  await waitForApi()

  const entraStart = await fetch(`http://127.0.0.1:${apiPort}/api/auth/entra/start`, { redirect: 'manual' })
  assert.equal(entraStart.status, 302)
  const authorizeUrl = new URL(entraStart.headers.get('location'))
  assert.equal(authorizeUrl.origin, 'https://login.microsoftonline.com')
  assert.equal(authorizeUrl.pathname, '/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/oauth2/v2.0/authorize')
  assert.equal(authorizeUrl.searchParams.get('code_challenge_method'), 'S256')
  assert.match(authorizeUrl.searchParams.get('code_challenge'), /^[A-Za-z0-9_-]+$/)
  const entraState = authorizeUrl.searchParams.get('state')
  const entraStateCookie = entraStart.headers.get('set-cookie').match(/devsecops_entra_state=([^;]+)/)?.[1]
  assert.equal(entraStateCookie, entraState)
  const entraCancelled = await fetch(`http://127.0.0.1:${apiPort}/api/auth/entra/callback?error=access_denied&state=${encodeURIComponent(entraState)}`, {
    headers: { Cookie: `devsecops_entra_state=${entraStateCookie}` },
    redirect: 'manual',
  })
  assert.equal(entraCancelled.status, 302)
  assert.match(entraCancelled.headers.get('location'), /entra_error=Microsoft\+sign-in\+was\+cancelled/)

  const account = { username: 'auth_test_user', email: 'auth-test@example.test', password: 'InitialPassword123!' }
  const signup = await post('/api/auth/signup', account)
  assert.equal(signup.status, 201)
  assert.equal((await signup.json()).message, 'Account is created successfully')
  assert.equal(signup.headers.get('set-cookie'), null)
  const signedOutSession = await fetch(`http://127.0.0.1:${apiPort}/api/session`)
  assert.equal((await signedOutSession.json()).user, null)

  const duplicate = await post('/api/auth/signup', account)
  assert.equal(duplicate.status, 409)
  const unknownAccount = await post('/api/auth/login', { username: 'not_registered', password: 'SomePassword123!' })
  assert.equal(unknownAccount.status, 401)
  assert.equal(unknownAccount.headers.get('set-cookie'), null)
  const wrongPassword = await post('/api/auth/login', { username: account.username, password: 'WrongPassword123!' })
  assert.equal(wrongPassword.status, 401)
  const providerOnlyAttempt = await post('/api/github/connect', { token: 'ghp_syntheticpatvalue1234567890' })
  assert.equal(providerOnlyAttempt.status, 401)
  assert.equal(providerOnlyAttempt.headers.get('set-cookie'), null)
  const providerDataWithoutAccount = await fetch(`http://127.0.0.1:${apiPort}/api/github/data`)
  assert.equal(providerDataWithoutAccount.status, 401)
  const codeQualityWithoutAccount = await fetch(`http://127.0.0.1:${apiPort}/api/github/code-quality`)
  assert.equal(codeQualityWithoutAccount.status, 401)
  const correctPassword = await post('/api/auth/login', { username: account.username, password: account.password })
  assert.equal(correctPassword.status, 200)
  const emailLogin = await post('/api/auth/login', { identifier: account.email.toUpperCase(), password: account.password })
  assert.equal(emailLogin.status, 200)
  assert.match(emailLogin.headers.get('set-cookie'), /HttpOnly/i)
  const sessionCookie = correctPassword.headers.get('set-cookie').split(';')[0]
  assert.match(correctPassword.headers.get('set-cookie'), /HttpOnly/i)
  const session = await fetch(`http://127.0.0.1:${apiPort}/api/session`, { headers: { Cookie: sessionCookie } })
  const loggedInSession = await session.json()
  assert.equal(loggedInSession.user.username, account.username)

  const sonarConnect = await post('/api/sonarcloud/connect', {
    organization: 'demo-org',
    projectKey: 'demo-org_demo-project',
    token: 'synthetic-sonarcloud-token',
  }, sessionCookie)
  assert.equal(sonarConnect.status, 200)
  const sonarResults = await sonarConnect.json()
  assert.equal(sonarResults.qualityGate, 'OK')
  assert.equal(sonarResults.measures.bugs, 2)
  assert.equal(sonarResults.measures.coverage, 88.4)
  assert.equal(sonarResults.measures.linesOfCode, 2450)
  assert.equal(JSON.stringify(sonarResults).includes('synthetic-sonarcloud-token'), false)

  const invalidAzureConnect = await post('/api/azure-resources/connect', {
    tenantId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    clientId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    subscriptionId: '11111111-1111-4111-8111-111111111111',
    clientSecret: 'synthetic-invalid-client-secret',
  }, sessionCookie)
  assert.equal(invalidAzureConnect.status, 401)
  const invalidAzureMessage = await invalidAzureConnect.json()
  assert.match(invalidAzureMessage.error, /client secret VALUE/i)
  assert.equal(invalidAzureMessage.error.includes('synthetic-invalid-client-secret'), false)

  const azureSubscriptionConnect = await post('/api/azure-resources/connect', {
    tenantId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    clientId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    subscriptionId: '11111111-1111-4111-8111-111111111111',
    clientSecret: 'synthetic-azure-client-secret',
  }, sessionCookie)
  assert.equal(azureSubscriptionConnect.status, 200)
  const azureInventory = await azureSubscriptionConnect.json()
  assert.equal(azureInventory.subscription.name, 'Production Azure')
  assert.deepEqual(azureInventory.resourceGroups, ['rg-app-prod'])
  assert.equal(azureInventory.resources[0].name, 'payments-api')

  const azureConnect = await post('/api/azure/connect', { organization: 'test-org', token: 'synthetic-azure-pat-token' }, sessionCookie)
  assert.equal(azureConnect.status, 200)
  assert.equal((await azureConnect.json()).organization, 'test-org')
  const combinedSession = await fetch(`http://127.0.0.1:${apiPort}/api/session`, { headers: { Cookie: sessionCookie } })
  assert.deepEqual(await combinedSession.json(), { user: { id: loggedInSession.user.id, username: account.username, name: account.username, login: account.username }, authProvider: 'local', githubConnected: false, azureConnected: true, azureOrganization: 'test-org', sonarCloudConnected: true, sonarCloudOrganization: 'demo-org', sonarCloudProjectKey: 'demo-org_demo-project', sonarCloudProjectName: 'Demo Project', azureResourceManagerConnected: true, azureSubscriptionName: 'Production Azure' })
  const azureDataResponse = await fetch(`http://127.0.0.1:${apiPort}/api/azure/data`, { headers: { Cookie: sessionCookie } })
  assert.equal(azureDataResponse.status, 200)
  const azureData = await azureDataResponse.json()
  assert.equal(azureData.totalRepositoryCount, 1)
  assert.equal(azureData.repos[0].name, 'azure-api')
  assert.equal(azureData.pullRequests[0].title, 'Add Azure endpoint')
  assert.equal(azureData.pullRequests[0].description, 'Expose the health endpoint for deployment checks.')
  assert.equal(azureData.pullRequests[0].author, 'Azure Dev')
  assert.equal(azureData.pullRequests[0].branch, 'feature/endpoint')
  assert.equal(azureData.pullRequests[0].isBot, false)
  assert.equal(azureData.pullRequests[1].isBot, true)
  assert.equal(JSON.stringify(azureData).includes('synthetic-azure-pat-token'), false)
  const azureReview = await post('/api/azure/review', { projectId: '11111111-1111-4111-8111-111111111111', repositoryId: '22222222-2222-4222-8222-222222222222', pullRequestId: 17, decision: 'Approved' }, sessionCookie)
  assert.equal(azureReview.status, 200)
  assert.equal((await azureReview.json()).vote, 10)

  const githubConnect = await post('/api/github/connect', { token: 'ghp_syntheticgithubpatvalue123456' }, sessionCookie)
  assert.equal(githubConnect.status, 200)
  assert.equal((await githubConnect.json()).githubUser.login, 'connected-github')
  const bothProvidersSession = await fetch(`http://127.0.0.1:${apiPort}/api/session`, { headers: { Cookie: sessionCookie } })
  assert.deepEqual(await bothProvidersSession.json(), { user: { id: loggedInSession.user.id, username: account.username, name: account.username, login: account.username }, authProvider: 'local', githubConnected: true, azureConnected: true, azureOrganization: 'test-org', sonarCloudConnected: true, sonarCloudOrganization: 'demo-org', sonarCloudProjectKey: 'demo-org_demo-project', sonarCloudProjectName: 'Demo Project', azureResourceManagerConnected: true, azureSubscriptionName: 'Production Azure' })
  const githubDataResponse = await fetch(`http://127.0.0.1:${apiPort}/api/github/data`, { headers: { Cookie: sessionCookie } })
  assert.equal(githubDataResponse.status, 200)
  const githubData = await githubDataResponse.json()
  assert.equal(githubData.repos[0].name, 'smoke-repo')
  assert.equal(githubData.pullRequests[0].title, 'Persist GitHub connection')
  assert.equal(githubData.pullRequests[0].description, 'Keep provider details available for reviewers.')
  assert.equal(githubData.pullRequests[0].author, 'author')
  assert.equal(githubData.pullRequests[0].branch, 'feature/persistence')
  assert.equal(githubData.pullRequests[0].isBot, false)
  assert.equal(githubData.pullRequests[1].isBot, true)
  const codeQualityResponse = await fetch(`http://127.0.0.1:${apiPort}/api/github/code-quality`, { headers: { Cookie: sessionCookie } })
  assert.equal(codeQualityResponse.status, 200)
  const codeQuality = await codeQualityResponse.json()
  assert.equal(codeQuality.workflowRuns[0].workflow, 'CodeQIL Analysis')
  assert.equal(codeQuality.workflowRuns[0].conclusion, 'success')
  assert.equal(codeQuality.alerts[0].rule, 'SQL injection risk')
  assert.equal(codeQuality.alerts[0].path, 'src/db.ts')

  const resetRequest = await post('/api/auth/password-reset/request', { email: account.email })
  assert.equal(resetRequest.status, 200)
  assert.match((await resetRequest.json()).message, /If an account exists/)
  assert.equal(deliveredMessages.length, 1)
  const deliveredPin = deliveredMessages[0].match(/reset PIN is (\d{4})/i)?.[1]
  assert.ok(deliveredPin, 'email should contain a 4-digit PIN')

  const reset = await post('/api/auth/password-reset/confirm', { email: account.email, pin: deliveredPin, password: 'UpdatedPassword456!' })
  assert.equal(reset.status, 200)
  const oldPassword = await post('/api/auth/login', { username: account.username, password: account.password })
  assert.equal(oldPassword.status, 401)
  const newPassword = await post('/api/auth/login', { username: account.username, password: 'UpdatedPassword456!' })
  assert.equal(newPassword.status, 200)
  const pinReuse = await post('/api/auth/password-reset/confirm', { email: account.email, pin: deliveredPin, password: 'AnotherPassword789!' })
  assert.equal(pinReuse.status, 400)

  await stopApi()
  startApi()
  await waitForApi()
  const persistedLogin = await post('/api/auth/login', { username: account.username, password: 'UpdatedPassword456!' })
  assert.equal(persistedLogin.status, 200)
  const persistedCookie = persistedLogin.headers.get('set-cookie').split(';')[0]
  const restoredProviders = await fetch(`http://127.0.0.1:${apiPort}/api/session`, { headers: { Cookie: persistedCookie } })
  assert.deepEqual(await restoredProviders.json(), { user: { id: loggedInSession.user.id, username: account.username, name: account.username, login: account.username }, authProvider: 'local', githubConnected: true, azureConnected: true, azureOrganization: 'test-org', sonarCloudConnected: true, sonarCloudOrganization: 'demo-org', sonarCloudProjectKey: 'demo-org_demo-project', sonarCloudProjectName: 'Demo Project', azureResourceManagerConnected: true, azureSubscriptionName: 'Production Azure' })
  const restoredSonarResponse = await fetch(`http://127.0.0.1:${apiPort}/api/sonarcloud/data`, { headers: { Cookie: persistedCookie } })
  assert.equal((await restoredSonarResponse.json()).measures.codeSmells, 17)
  const restoredInventoryResponse = await fetch(`http://127.0.0.1:${apiPort}/api/azure-resources/data`, { headers: { Cookie: persistedCookie } })
  assert.equal((await restoredInventoryResponse.json()).resources[1].name, 'aks-prod')
  const restoredAzureData = await fetch(`http://127.0.0.1:${apiPort}/api/azure/data`, { headers: { Cookie: persistedCookie } })
  assert.equal((await restoredAzureData.json()).repos[0].name, 'azure-api')
  const restoredGithubData = await fetch(`http://127.0.0.1:${apiPort}/api/github/data`, { headers: { Cookie: persistedCookie } })
  assert.equal((await restoredGithubData.json()).repos[0].name, 'smoke-repo')
  await stopApi()
  const credentialDb = new DatabaseSync(join(temporaryDirectory, 'accounts.sqlite'), { readOnly: true })
  const savedCredentials = credentialDb.prepare('SELECT provider, encrypted_token FROM provider_credentials ORDER BY provider').all()
  credentialDb.close()
  assert.deepEqual(savedCredentials.map((credential) => credential.provider), ['azure', 'azure-resource-manager', 'github', 'sonarcloud'])
  assert.equal(savedCredentials.some((credential) => credential.encrypted_token.includes('synthetic')), false)
})

test('login continues when a saved provider credential cannot be decrypted', async () => {
  temporaryDirectory = await mkdtemp(join(tmpdir(), 'devsecops-invalid-credential-test-'))
  smtpServer = createMockSmtp()
  smtpPort = await listen(smtpServer)
  azureMockServer = createAzureMock()
  azureMockPort = await listen(azureMockServer)
  const portProbe = net.createServer()
  apiPort = await listen(portProbe)
  await new Promise((resolve, reject) => portProbe.close((error) => error ? reject(error) : resolve()))
  startApi()
  await waitForApi()

  const account = { username: 'credential.recovery', email: 'credential-recovery@example.test', password: 'Password123!' }
  const signup = await post('/api/auth/signup', account)
  assert.equal(signup.status, 201)
  const login = await post('/api/auth/login', { username: account.username, password: account.password })
  const initialCookie = login.headers.get('set-cookie').split(';')[0]
  const githubConnect = await post('/api/github/connect', { token: 'ghp_syntheticgithubpatvalue123456' }, initialCookie)
  assert.equal(githubConnect.status, 200)
  const azureConnect = await post('/api/azure/connect', { organization: 'test-org', token: 'synthetic-azure-pat-token' }, initialCookie)
  assert.equal(azureConnect.status, 200)

  await stopApi()
  const credentialDb = new DatabaseSync(join(temporaryDirectory, 'accounts.sqlite'))
  credentialDb.prepare('UPDATE provider_credentials SET encrypted_token = ? WHERE provider = ?').run('invalid-encrypted-token', 'github')
  credentialDb.close()

  startApi()
  await waitForApi()
  const restoredLogin = await post('/api/auth/login', { username: account.username, password: account.password })
  assert.equal(restoredLogin.status, 200)
  const restoredCookie = restoredLogin.headers.get('set-cookie').split(';')[0]
  const restoredSession = await fetch(`http://127.0.0.1:${apiPort}/api/session`, { headers: { Cookie: restoredCookie } })
  assert.deepEqual(await restoredSession.json(), {
    authProvider: 'local',
    user: { id: (await (await post('/api/auth/login', { username: account.username, password: account.password })).json()).user.id, username: account.username, name: account.username, login: account.username },
    githubConnected: false,
    azureConnected: true,
    azureOrganization: 'test-org',
  })
  await stopApi()
})

test('GitHub review updates existing review when provider returns 422 duplicate review', async () => {
  temporaryDirectory = await mkdtemp(join(tmpdir(), 'devsecops-review-test-'))
  smtpServer = createMockSmtp()
  smtpPort = await listen(smtpServer)
  azureMockServer = createAzureMock()
  azureMockPort = await listen(azureMockServer)
  const portProbe = net.createServer()
  apiPort = await listen(portProbe)
  await new Promise((resolve, reject) => portProbe.close((error) => error ? reject(error) : resolve()))
  startApi()
  await waitForApi()

  const account = { username: 'reviewer.user', email: 'reviewer@example.test', password: 'Password123!' }
  const signup = await post('/api/auth/signup', account)
  assert.equal(signup.status, 201)
  const login = await post('/api/auth/login', { username: account.username, password: account.password })
  assert.equal(login.status, 200)
  const cookie = login.headers.get('set-cookie').split(';')[0]

  const connect = await post('/api/github/connect', { token: 'ghp_syntheticgithubpatvalue123456' }, cookie)
  assert.equal(connect.status, 200)
  const review = await post('/api/github/review', { repository: 'connected-github/smoke-repo', pullNumber: 7, decision: 'Approved' }, cookie)
  assert.equal(review.status, 200)
  assert.equal((await review.json()).ok, true)

  await stopApi()
})

test('IAM user listing returns profiles, groups, and role metadata', async () => {
  temporaryDirectory = await mkdtemp(join(tmpdir(), 'devsecops-iam-test-'))
  smtpServer = createMockSmtp()
  smtpPort = await listen(smtpServer)
  azureMockServer = createAzureMock()
  azureMockPort = await listen(azureMockServer)
  const portProbe = net.createServer()
  apiPort = await listen(portProbe)
  await new Promise((resolve, reject) => portProbe.close((error) => error ? reject(error) : resolve()))
  startApi()
  await waitForApi()

  const alice = { username: 'alice.admin', email: 'alice@example.test', password: 'Password123!' }
  const bob = { username: 'bob.reader', email: 'bob@example.test', password: 'Password456!' }
  const firstSignup = await post('/api/auth/signup', alice)
  assert.equal(firstSignup.status, 201)
  const secondSignup = await post('/api/auth/signup', bob)
  assert.equal(secondSignup.status, 201)

  const login = await post('/api/auth/login', { username: alice.username, password: alice.password })
  assert.equal(login.status, 200)
  const sessionCookie = login.headers.get('set-cookie').split(';')[0]

  const response = await fetch(`http://127.0.0.1:${apiPort}/api/users`, { headers: { Cookie: sessionCookie } })
  assert.equal(response.status, 200)
  const payload = await response.json()
  assert.ok(Array.isArray(payload.users))
  assert.equal(payload.users.length >= 2, true)
  const aliceEntry = payload.users.find((entry) => entry.username === alice.username)
  assert.ok(aliceEntry)
  assert.equal(aliceEntry.role, 'reader')
  assert.deepEqual(aliceEntry.groups, ['engineering'])
  assert.ok(payload.users.some((entry) => entry.username === bob.username))
})

test('IAM user deletion removes the selected account', async () => {
  temporaryDirectory = await mkdtemp(join(tmpdir(), 'devsecops-iam-delete-test-'))
  smtpServer = createMockSmtp()
  smtpPort = await listen(smtpServer)
  azureMockServer = createAzureMock()
  azureMockPort = await listen(azureMockServer)
  const portProbe = net.createServer()
  apiPort = await listen(portProbe)
  await new Promise((resolve, reject) => portProbe.close((error) => error ? reject(error) : resolve()))
  startApi()
  await waitForApi()

  const adminAccount = { username: 'admin.delete', email: 'admin-delete@example.test', password: 'Password123!' }
  const deleteUserAccount = { username: 'delete.me', email: 'delete@example.test', password: 'Password456!' }
  const adminSignup = await post('/api/auth/signup', adminAccount)
  assert.equal(adminSignup.status, 201)
  const targetSignup = await post('/api/auth/signup', deleteUserAccount)
  assert.equal(targetSignup.status, 201)

  const login = await post('/api/auth/login', { username: adminAccount.username, password: adminAccount.password })
  assert.equal(login.status, 200)
  const sessionCookie = login.headers.get('set-cookie').split(';')[0]
  const userListBefore = await fetch(`http://127.0.0.1:${apiPort}/api/users`, { headers: { Cookie: sessionCookie } })
  const createdUser = (await userListBefore.json()).users.find((entry) => entry.username === deleteUserAccount.username)
  assert.ok(createdUser)

  const deleteResponse = await fetch(`http://127.0.0.1:${apiPort}/api/users/${createdUser.id}`, {
    method: 'DELETE',
    headers: { Cookie: sessionCookie },
  })
  assert.equal(deleteResponse.status, 200)
  const payload = await deleteResponse.json()
  assert.equal(payload.username, deleteUserAccount.username)

  const listAfter = await fetch(`http://127.0.0.1:${apiPort}/api/users`, { headers: { Cookie: sessionCookie } })
  assert.equal(listAfter.status, 200)
  const result = await listAfter.json()
  assert.equal(result.users.some((entry) => entry.username === deleteUserAccount.username), false)
})

test('Azure DevOps ignores projects that do not expose Git repositories', async () => {
  temporaryDirectory = await mkdtemp(join(tmpdir(), 'devsecops-azure-no-repos-test-'))
  smtpServer = createMockSmtp()
  smtpPort = await listen(smtpServer)
  azureMockServer = http.createServer((request, response) => {
    const url = new URL(request.url, 'http://localhost')
    if (url.pathname === '/test-org/_apis/projects') {
      sendJson(response, 200, { value: [
        { id: '11111111-1111-4111-8111-111111111111', name: 'Platform', state: 'wellFormed' },
        { id: '22222222-2222-4222-8222-222222222222', name: 'AzureContainerAPps', state: 'wellFormed' },
        { id: '44444444-4444-4444-8444-444444444444', name: 'Restricted', state: 'wellFormed' },
      ] })
      return
    }
    if (url.pathname === '/test-org/Platform/_apis/git/repositories') {
      sendJson(response, 200, { value: [{ id: '33333333-3333-4333-8333-333333333333', name: 'azure-api', defaultBranch: 'refs/heads/main', webUrl: 'https://dev.azure.com/test-org/_git/azure-api' }] })
      return
    }
    if (url.pathname === '/test-org/AzureContainerAPps/_apis/git/repositories') {
      sendJson(response, 404, { message: 'Project does not have any Git repositories.' })
      return
    }
    if (url.pathname === '/test-org/Restricted/_apis/git/repositories') {
      sendJson(response, 403, { message: 'Forbidden' })
      return
    }
    if (url.pathname === '/test-org/11111111-1111-4111-8111-111111111111/_apis/git/repositories/33333333-3333-4333-8333-333333333333/pullrequests') {
      sendJson(response, 200, { value: [] })
      return
    }
    sendJson(response, 404, { message: `Unhandled mock path: ${url.pathname}` })
  })
  azureMockPort = await listen(azureMockServer)
  const portProbe = net.createServer()
  apiPort = await listen(portProbe)
  await new Promise((resolve, reject) => portProbe.close((error) => error ? reject(error) : resolve()))
  startApi()
  await waitForApi()

  const user = { username: 'azure.no.repos', email: 'azure-no-repos@example.test', password: 'Password123!' }
  const signup = await post('/api/auth/signup', user)
  assert.equal(signup.status, 201)
  const login = await post('/api/auth/login', { username: user.username, password: user.password })
  assert.equal(login.status, 200)
  const sessionCookie = login.headers.get('set-cookie').split(';')[0]

  const azureConnect = await post('/api/azure/connect', { organization: 'test-org', token: 'synthetic-azure-pat-token' }, sessionCookie)
  assert.equal(azureConnect.status, 200)

  const azureDataResponse = await fetch(`http://127.0.0.1:${apiPort}/api/azure/data`, { headers: { Cookie: sessionCookie } })
  assert.equal(azureDataResponse.status, 200)
  const azureData = await azureDataResponse.json()
  assert.equal(azureData.totalRepositoryCount, 1)
  assert.equal(azureData.unavailable.length, 1)
  assert.match(azureData.unavailable[0], /Restricted \(HTTP 403\).*Code \(Read\).*access to this project/i)
})

after(async () => {
  await stopApi()
  if (smtpServer?.listening) await new Promise((resolve) => smtpServer.close(resolve))
  if (azureMockServer?.listening) await new Promise((resolve) => azureMockServer.close(resolve))
  if (temporaryDirectory) await rm(temporaryDirectory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })
})
