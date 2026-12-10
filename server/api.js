import 'dotenv/config'
import crypto from 'node:crypto'
import { createReadStream, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { dirname, extname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { DatabaseSync } from 'node:sqlite'
import nodemailer from 'nodemailer'

const isProduction = process.env.NODE_ENV === 'production'
const port = Number(process.env.PORT || process.env.API_PORT || 3001)
const frontendRoot = resolve(fileURLToPath(new URL('../dist', import.meta.url)))
const contentTypes = {
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.ico': 'image/x-icon',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
  '.webp': 'image/webp',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
}
const sessionCookie = 'devsecops_session'
const sessionLifetime = 8 * 60 * 60 * 1000
const resetLifetime = 10 * 60 * 1000
const resetCooldown = 60 * 1000
const entraStateLifetime = 10 * 60 * 1000
const maxResetAttempts = 5
const sessions = new Map()
const resetRequestWindows = new Map()
const entraLoginAttempts = new Map()
const apiVersion = '2022-11-28'
const scrypt = promisify(crypto.scrypt)
const databasePath = process.env.DATABASE_PATH || fileURLToPath(new URL('../data/accounts.sqlite', import.meta.url))
const providerKeyPath = process.env.PROVIDER_TOKEN_KEY_PATH || fileURLToPath(new URL('../data/provider-token.key', import.meta.url))

mkdirSync(dirname(databasePath), { recursive: true })
mkdirSync(dirname(providerKeyPath), { recursive: true })

function loadProviderEncryptionKey() {
  if (process.env.PROVIDER_TOKEN_ENCRYPTION_KEY) {
    const configuredKey = Buffer.from(process.env.PROVIDER_TOKEN_ENCRYPTION_KEY, 'base64')
    if (configuredKey.length !== 32) throw new Error('PROVIDER_TOKEN_ENCRYPTION_KEY must be a base64-encoded 32-byte key')
    return configuredKey
  }
  if (existsSync(providerKeyPath)) {
    const storedKey = readFileSync(providerKeyPath)
    if (storedKey.length !== 32) throw new Error(`Provider token key at ${providerKeyPath} is invalid`)
    return storedKey
  }
  const generatedKey = crypto.randomBytes(32)
  try {
    writeFileSync(providerKeyPath, generatedKey, { flag: 'wx', mode: 0o600 })
    return generatedKey
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error
    const storedKey = readFileSync(providerKeyPath)
    if (storedKey.length !== 32) throw new Error(`Provider token key at ${providerKeyPath} is invalid`)
    return storedKey
  }
}

const providerEncryptionKey = loadProviderEncryptionKey()
const database = new DatabaseSync(databasePath)
database.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    password_salt TEXT NOT NULL,
    groups TEXT NOT NULL DEFAULT '["engineering"]',
    role TEXT NOT NULL DEFAULT 'reader',
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS password_resets (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    pin_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    sent_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS provider_credentials (
    account_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    encrypted_token TEXT NOT NULL,
    config_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (account_id, provider)
  );
`)
const userInfoColumns = new Set(database.prepare('PRAGMA table_info(users)').all().map((column) => column.name))
if (!userInfoColumns.has('groups')) database.exec(`ALTER TABLE users ADD COLUMN groups TEXT NOT NULL DEFAULT '["engineering"]'`)
if (!userInfoColumns.has('role')) database.exec(`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'reader'`)
if (!userInfoColumns.has('entra_object_id')) database.exec(`ALTER TABLE users ADD COLUMN entra_object_id TEXT`)
if (!userInfoColumns.has('entra_tenant_id')) database.exec(`ALTER TABLE users ADD COLUMN entra_tenant_id TEXT`)
database.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_entra_object_id ON users(entra_object_id) WHERE entra_object_id IS NOT NULL`)

const sessionCleanup = setInterval(() => {
  const now = Date.now()
  for (const [id, session] of sessions) {
    if (session.expiresAt <= now) sessions.delete(id)
  }
  for (const [key, window] of resetRequestWindows) {
    if (window.resetAt <= now) resetRequestWindows.delete(key)
  }
  for (const [state, attempt] of entraLoginAttempts) {
    if (attempt.expiresAt <= now) entraLoginAttempts.delete(state)
  }
}, 60 * 60 * 1000)
sessionCleanup.unref()

function sendJson(response, status, value, headers = {}) {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers })
  response.end(JSON.stringify(value))
}

function scanSignalFor(response) {
  const controller = new AbortController()
  response.once('close', () => {
    if (!response.writableEnded) controller.abort()
  })
  return controller.signal
}

function cookiesFrom(request) {
  return Object.fromEntries((request.headers.cookie || '').split(';').map((cookie) => {
    const separator = cookie.indexOf('=')
    if (separator < 0) return ['', '']
    return [cookie.slice(0, separator).trim(), decodeURIComponent(cookie.slice(separator + 1).trim())]
  }).filter(([key]) => key))
}

function appendCookie(response, cookie) {
  const current = response.getHeader('Set-Cookie')
  response.setHeader('Set-Cookie', current ? [...(Array.isArray(current) ? current : [current]), cookie] : cookie)
}

function setSessionCookie(response, id) {
  appendCookie(response, `${sessionCookie}=${encodeURIComponent(id)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(sessionLifetime / 1000)}${isProduction ? '; Secure' : ''}`)
}

function clearSessionCookie(response) {
  appendCookie(response, `${sessionCookie}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${isProduction ? '; Secure' : ''}`)
}

function getSession(request) {
  const id = cookiesFrom(request)[sessionCookie]
  if (!id) return null
  const session = sessions.get(id)
  if (!session) return null
  if (session.expiresAt <= Date.now()) {
    sessions.delete(id)
    return null
  }
  if (!session.accountId || !database.prepare('SELECT id FROM users WHERE id = ?').get(session.accountId)) {
    sessions.delete(id)
    return null
  }
  return session
}

function publicAccount(user) {
  return { id: user.id, username: user.username, name: user.username, login: user.username }
}

function parseUserGroups(groupsValue) {
  if (Array.isArray(groupsValue)) return groupsValue.filter((group) => typeof group === 'string' && group.trim()).map((group) => group.trim())
  if (typeof groupsValue !== 'string') return []
  const trimmed = groupsValue.trim()
  if (!trimmed) return []
  try {
    const parsed = JSON.parse(trimmed)
    if (Array.isArray(parsed)) return parsed.filter((group) => typeof group === 'string' && group.trim()).map((group) => group.trim())
  } catch {
    // Fall through to CSV parsing below.
  }
  return trimmed.split(',').map((group) => group.trim()).filter(Boolean)
}

function encryptProviderToken(token) {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', providerEncryptionKey, iv)
  const ciphertext = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()])
  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url')
}

function decryptProviderToken(encryptedToken) {
  const payload = Buffer.from(encryptedToken, 'base64url')
  if (payload.length < 29) throw new Error('Stored provider credential is invalid')
  const iv = payload.subarray(0, 12)
  const authTag = payload.subarray(12, 28)
  const ciphertext = payload.subarray(28)
  const decipher = crypto.createDecipheriv('aes-256-gcm', providerEncryptionKey, iv)
  decipher.setAuthTag(authTag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
}

function saveProviderCredential(accountId, provider, token, configuration) {
  database.prepare(`INSERT INTO provider_credentials (account_id, provider, encrypted_token, config_json, updated_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(account_id, provider) DO UPDATE SET encrypted_token=excluded.encrypted_token, config_json=excluded.config_json, updated_at=excluded.updated_at`)
    .run(accountId, provider, encryptProviderToken(token), JSON.stringify(configuration), Date.now())
}

function loadProviderCredentials(accountId) {
  const rows = database.prepare('SELECT provider, encrypted_token, config_json FROM provider_credentials WHERE account_id = ?').all(accountId)
  const credentials = {}
  for (const row of rows) {
    try {
      const token = decryptProviderToken(row.encrypted_token)
      const configuration = JSON.parse(row.config_json)
      if (row.provider === 'github') credentials.github = { token, ...configuration }
      if (row.provider === 'azure') credentials.azureDevOps = { token, ...configuration }
      if (row.provider === 'azure-resource-manager') credentials.azureResourceManager = { ...JSON.parse(token), ...configuration }
      if (row.provider === 'sonarcloud') credentials.sonarCloud = { token, ...configuration }
    } catch {
      console.warn(`Unable to restore the saved ${row.provider} connection; sign-in will continue without it.`)
    }
  }
  return credentials
}

function createAccountSession(response, user, status = 200, redirectTo = '') {
  const id = crypto.randomBytes(32).toString('base64url')
  const credentials = loadProviderCredentials(user.id)
  const session = { user: publicAccount(user), accountId: user.id, expiresAt: Date.now() + sessionLifetime }
  if (credentials.github) {
    session.token = credentials.github.token
    session.githubUser = credentials.github.profile
  }
  if (credentials.azureDevOps) session.azureDevOps = credentials.azureDevOps
  if (credentials.azureResourceManager) session.azureResourceManager = credentials.azureResourceManager
  if (credentials.sonarCloud) session.sonarCloud = credentials.sonarCloud
  sessions.set(id, session)
  setSessionCookie(response, id)
  if (redirectTo) {
    response.writeHead(302, { Location: redirectTo, 'Cache-Control': 'no-store' })
    response.end()
  } else {
    sendJson(response, status, { user: publicAccount(user) })
  }
}

async function passwordHash(password, salt) {
  return (await scrypt(password, salt, 64)).toString('hex')
}

function hashesMatch(left, right) {
  const leftBuffer = Buffer.from(left, 'hex')
  const rightBuffer = Buffer.from(right, 'hex')
  return leftBuffer.length === rightBuffer.length && crypto.timingSafeEqual(leftBuffer, rightBuffer)
}

function validEmail(value) {
  return typeof value === 'string' && value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)
}

function getMailTransport() {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM } = process.env
  if (!SMTP_HOST || !SMTP_PORT || !SMTP_USER || !SMTP_PASSWORD || !SMTP_FROM) return null
  const mailPort = Number(SMTP_PORT)
  if (!Number.isInteger(mailPort) || mailPort < 1 || mailPort > 65535) return null
  return {
    transport: nodemailer.createTransport({
      host: SMTP_HOST,
      port: mailPort,
      secure: process.env.SMTP_SECURE === 'true' || mailPort === 465,
      auth: { user: SMTP_USER, pass: SMTP_PASSWORD },
    }),
    from: SMTP_FROM,
  }
}

function rateLimited(key, limit, duration) {
  const now = Date.now()
  const current = resetRequestWindows.get(key)
  if (!current || current.resetAt <= now) {
    resetRequestWindows.set(key, { count: 1, resetAt: now + duration })
    return false
  }
  current.count += 1
  return current.count > limit
}

function pinHash(userId, pin) {
  const secret = process.env.RESET_PIN_SECRET || process.env.SESSION_SECRET
  if (!secret || secret.length < 32) throw new Error('Reset PIN signing secret is not configured')
  return crypto.createHmac('sha256', secret).update(`${userId}:${pin}`).digest('hex')
}

async function githubRequest(token, path, options = {}) {
  const apiBase = process.env.GITHUB_API_BASE_URL || 'https://api.github.com'
  const { signal: scanSignal, ...fetchOptions } = options
  const response = await fetch(`${apiBase}${path}`, {
    ...fetchOptions,
    headers: {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${token}`,
      'X-GitHub-Api-Version': apiVersion,
      'User-Agent': 'Sentinel-Ops-DevSecOps-Dashboard',
      ...options.headers,
    },
    signal: scanSignal ? AbortSignal.any([scanSignal, AbortSignal.timeout(15000)]) : AbortSignal.timeout(15000),
  })
  let body = null
  if (response.status !== 204) {
    try { body = await response.json() } catch { body = null }
  }
  return { response, body }
}

async function sonarCloudRequest(token, path) {
  const apiBase = process.env.SONARCLOUD_API_BASE_URL || 'https://sonarcloud.io'
  const authorization = Buffer.from(`${token}:`).toString('base64')
  const response = await fetch(`${apiBase}${path}`, {
    headers: { Accept: 'application/json', Authorization: `Basic ${authorization}` },
    signal: AbortSignal.timeout(15000),
  })
  let body = null
  try { body = await response.json() } catch { body = null }
  return { response, body }
}

async function syncSonarCloudData(configuration) {
  const projectKey = encodeURIComponent(configuration.projectKey)
  const organization = encodeURIComponent(configuration.organization)
  const metricKeys = 'alert_status,bugs,vulnerabilities,code_smells,coverage,duplicated_lines_density,ncloc,reliability_rating,security_rating,sqale_rating'
  const [gateResult, measuresResult] = await Promise.all([
    sonarCloudRequest(configuration.token, `/api/qualitygates/project_status?projectKey=${projectKey}&organization=${organization}`),
    sonarCloudRequest(configuration.token, `/api/measures/component?component=${projectKey}&metricKeys=${metricKeys}&organization=${organization}`),
  ])
  for (const result of [gateResult, measuresResult]) {
    if (result.response.status === 401 || result.response.status === 403) {
      return { error: 'SonarCloud rejected the token or project access. Check the token and project permissions.', status: result.response.status }
    }
  }
  if (!gateResult.response.ok || !gateResult.body?.projectStatus) {
    return { error: gateResult.body?.errors?.[0]?.msg || `Could not load the SonarCloud quality gate (${gateResult.response.status}).`, status: gateResult.response.status || 502 }
  }
  if (!measuresResult.response.ok || !measuresResult.body?.component) {
    return { error: measuresResult.body?.errors?.[0]?.msg || `Could not load SonarCloud measures (${measuresResult.response.status}).`, status: measuresResult.response.status || 502 }
  }
  const measures = Object.fromEntries((measuresResult.body.component.measures || []).map((measure) => [measure.metric, measure.value]))
  const gate = gateResult.body.projectStatus
  return {
    organization: configuration.organization,
    projectKey: configuration.projectKey,
    projectName: configuration.projectName || measuresResult.body.component.name || configuration.projectKey,
    projectUrl: `https://sonarcloud.io/project/overview?id=${encodeURIComponent(configuration.projectKey)}&organization=${encodeURIComponent(configuration.organization)}`,
    qualityGate: gate.status,
    conditions: gate.conditions || [],
    measures: {
      bugs: Number(measures.bugs || 0),
      vulnerabilities: Number(measures.vulnerabilities || 0),
      codeSmells: Number(measures.code_smells || 0),
      coverage: measures.coverage == null ? null : Number(measures.coverage),
      duplicatedLinesDensity: measures.duplicated_lines_density == null ? null : Number(measures.duplicated_lines_density),
      linesOfCode: Number(measures.ncloc || 0),
      reliabilityRating: measures.reliability_rating || null,
      securityRating: measures.security_rating || null,
      maintainabilityRating: measures.sqale_rating || null,
    },
    analyzedAt: measuresResult.body.component.analysisDate || null,
    syncedAt: new Date().toISOString(),
  }
}

async function azureRequest(token, organization, path, options = {}) {
  const credentials = Buffer.from(`:${token}`).toString('base64')
  const apiBase = process.env.AZURE_DEVOPS_API_BASE_URL || 'https://dev.azure.com'
  const { signal: scanSignal, ...fetchOptions } = options
  const response = await fetch(`${apiBase}/${encodeURIComponent(organization)}${path}`, {
    ...fetchOptions,
    headers: {
      Accept: 'application/json',
      Authorization: `Basic ${credentials}`,
      'Content-Type': 'application/json',
      ...options.headers,
    },
    signal: scanSignal ? AbortSignal.any([scanSignal, AbortSignal.timeout(15000)]) : AbortSignal.timeout(15000),
  })
  let body = null
  if (response.status !== 204) {
    try { body = await response.json() } catch { body = null }
  }
  return { response, body }
}

async function getAzureManagementToken(credentials) {
  const tokenUrl = process.env.AZURE_OAUTH_TOKEN_URL || `https://login.microsoftonline.com/${encodeURIComponent(credentials.tenantId)}/oauth2/v2.0/token`
  const response = await fetch(tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: credentials.clientId,
      client_secret: credentials.clientSecret,
      scope: 'https://management.azure.com/.default',
      grant_type: 'client_credentials',
    }),
    signal: AbortSignal.timeout(15000),
  })
  const body = await response.json().catch(() => null)
  if (!response.ok || typeof body?.access_token !== 'string') {
    const description = typeof body?.error_description === 'string'
      ? [...body.error_description].filter((character) => {
        const code = character.charCodeAt(0)
        return code > 31 && code !== 127
      }).join('').replaceAll(credentials.clientSecret, '[redacted]').slice(0, 360).trim()
      : ''
    const errorCode = typeof body?.error === 'string' ? body.error : ''
    const guidance = /AADSTS7000215|AADSTS7000222/i.test(description)
      ? ' Use the client secret VALUE (not its ID) and create a new secret if it has expired.'
      : /AADSTS700016/i.test(description)
        ? ' Check that the client ID belongs to an app registered in the selected tenant.'
        : ''
    const detail = description || (errorCode ? `Entra ID returned ${errorCode}.` : '')
    const error = new Error(`Azure could not issue a subscription access token.${detail ? ` ${detail}` : ' Check the service principal credentials and tenant.'}${guidance}`)
    error.status = response.status === 400 || response.status === 401 ? 401 : 502
    throw error
  }
  return body.access_token
}

async function azureManagementRequest(accessToken, pathOrUrl) {
  const apiBase = process.env.AZURE_RESOURCE_MANAGER_API_BASE_URL || 'https://management.azure.com'
  const baseUrl = new URL(apiBase)
  const url = new URL(pathOrUrl, `${baseUrl.origin}/`)
  if (url.origin !== baseUrl.origin) throw new Error('Azure returned an unexpected resource URL.')
  const response = await fetch(url, {
    headers: { Accept: 'application/json', Authorization: `Bearer ${accessToken}` },
    signal: AbortSignal.timeout(15000),
  })
  const body = await response.json().catch(() => null)
  return { response, body }
}

async function loadAzureResourceInventory(credentials) {
  const accessToken = await getAzureManagementToken(credentials)
  const subscriptionPath = `/subscriptions/${encodeURIComponent(credentials.subscriptionId)}?api-version=2022-12-01`
  const { response: subscriptionResponse, body: subscriptionBody } = await azureManagementRequest(accessToken, subscriptionPath)
  if (!subscriptionResponse.ok) {
    const error = new Error(subscriptionResponse.status === 403
      ? 'The service principal cannot read this subscription. Grant it Reader access and try again.'
      : 'Azure could not verify this subscription. Check its ID and service principal access.')
    error.status = subscriptionResponse.status === 401 ? 401 : subscriptionResponse.status === 403 ? 403 : 400
    throw error
  }

  const resources = []
  let nextUrl = `/subscriptions/${encodeURIComponent(credentials.subscriptionId)}/resources?api-version=2021-04-01`
  for (let page = 0; nextUrl && page < 20; page += 1) {
    const { response, body } = await azureManagementRequest(accessToken, nextUrl)
    if (!response.ok || !Array.isArray(body?.value)) {
      const error = new Error(response.status === 403
        ? 'The service principal cannot list resources in this subscription. Grant it Reader access and try again.'
        : 'Azure could not load resources for this subscription.')
      error.status = response.status === 401 ? 401 : response.status === 403 ? 403 : 502
      throw error
    }
    resources.push(...body.value.map((resource) => ({
      id: resource.id,
      name: resource.name,
      type: resource.type,
      resourceGroup: resource.resourceGroup || resource.id?.match(/\/resourceGroups\/([^/]+)/i)?.[1] || '',
      location: resource.location || '',
    })))
    nextUrl = typeof body.nextLink === 'string' ? body.nextLink : ''
  }

  return {
    subscription: { id: subscriptionBody.subscriptionId || credentials.subscriptionId, name: subscriptionBody.displayName || credentials.subscriptionId },
    resources,
    resourceGroups: [...new Set(resources.map((resource) => resource.resourceGroup).filter(Boolean))].sort(),
    syncedAt: new Date().toISOString(),
  }
}

async function readJson(request) {
  const chunks = []
  let size = 0
  for await (const chunk of request) {
    size += chunk.length
    if (size > 16 * 1024) throw new Error('Request body is too large')
    chunks.push(chunk)
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'))
}

async function listRepositories(token, signal) {
  const repositories = []
  for (let page = 1; page <= 10; page += 1) {
    const { response, body } = await githubRequest(token, `/user/repos?per_page=100&page=${page}&sort=updated&direction=desc&affiliation=owner,collaborator,organization_member`, { signal })
    if (!response.ok) return { error: body?.message || `GitHub returned ${response.status}`, status: response.status }
    if (!Array.isArray(body)) return { error: 'GitHub returned an unexpected repository response', status: 502 }
    repositories.push(...body)
    if (body.length < 100) break
  }
  return { repositories }
}

async function collectRepoData(token, repo, signal) {
  const owner = encodeURIComponent(repo.owner.login)
  const name = encodeURIComponent(repo.name)
  const base = `/repos/${owner}/${name}`
  const [codeAlerts, dependabotAlerts, secretAlerts, pullRequests] = await Promise.all([
    githubRequest(token, `${base}/code-scanning/alerts?state=open&per_page=100`, { signal }),
    githubRequest(token, `${base}/dependabot/alerts?state=open&per_page=100`, { signal }),
    githubRequest(token, `${base}/secret-scanning/alerts?state=open&per_page=100`, { signal }),
    githubRequest(token, `${base}/pulls?state=open&per_page=100`, { signal }),
  ])

  const issues = []
  const unavailable = new Set()
  const collectAlerts = (result, kind) => {
    if (result.response.ok && Array.isArray(result.body)) {
      for (const alert of result.body) issues.push({ kind, repo: repo.full_name, repoUrl: repo.html_url, ...alert })
      return
    }
    if ([401, 403, 404].includes(result.response.status)) unavailable.add(kind)
  }
  collectAlerts(codeAlerts, 'Code scanning')
  collectAlerts(dependabotAlerts, 'Dependabot')
  collectAlerts(secretAlerts, 'Secret scanning')
  if ([401, 403].includes(pullRequests.response.status)) unavailable.add('Pull requests')

  const prs = pullRequests.response.ok && Array.isArray(pullRequests.body)
    ? pullRequests.body.map((pullRequest) => ({
      id: pullRequest.id,
      number: pullRequest.number,
      title: pullRequest.title,
      description: pullRequest.body || '',
      repo: repo.full_name,
      htmlUrl: pullRequest.html_url,
      author: pullRequest.user?.login || 'Unknown',
      avatarUrl: pullRequest.user?.avatar_url || '',
      branch: pullRequest.head?.ref || '',
      createdAt: pullRequest.created_at,
      draft: Boolean(pullRequest.draft),
      isBot: pullRequest.user?.type === 'Bot' || /\[bot\]$/i.test(pullRequest.user?.login || ''),
    }))
    : []

  return { issues, pullRequests: prs, unavailable: [...unavailable] }
}

async function mapWithLimit(items, limit, mapper) {
  const results = new Array(items.length)
  let nextIndex = 0
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (nextIndex < items.length) {
      const index = nextIndex
      nextIndex += 1
      results[index] = await mapper(items[index])
    }
  }))
  return results
}

async function syncGitHubData(token, signal) {
  const listed = await listRepositories(token, signal)
  if (listed.error) return listed

  const repos = listed.repositories.map((repo) => ({
    id: repo.id,
    name: repo.name,
    fullName: repo.full_name,
    owner: repo.owner?.login || '',
    url: repo.html_url,
    private: Boolean(repo.private),
    language: repo.language || 'Unknown',
    updatedAt: repo.updated_at,
    defaultBranch: repo.default_branch || 'main',
    archived: Boolean(repo.archived),
    fork: Boolean(repo.fork),
  }))

  const scannedRepos = listed.repositories.filter((repo) => !repo.archived).slice(0, 25)
  const details = await mapWithLimit(scannedRepos, 5, (repo) => collectRepoData(token, repo, signal))
  const findings = details.flatMap((entry) => entry.issues)
  const pullRequests = details.flatMap((entry) => entry.pullRequests)
  const unavailable = [...new Set(details.flatMap((entry) => entry.unavailable))]

  return {
    repos,
    findings,
    pullRequests,
    scannedRepositoryCount: scannedRepos.length,
    totalRepositoryCount: repos.length,
    unavailable,
    syncedAt: new Date().toISOString(),
  }
}

async function syncGitHubCodeQuality(token, signal) {
  const listed = await listRepositories(token, signal)
  if (listed.error) return listed

  const scannedRepos = listed.repositories.filter((repo) => !repo.archived).slice(0, 25)
  const results = await mapWithLimit(scannedRepos, 5, async (repo) => {
    const owner = encodeURIComponent(repo.owner.login)
    const name = encodeURIComponent(repo.name)
    const base = `/repos/${owner}/${name}`
    const [runsResult, alertsResult] = await Promise.all([
      githubRequest(token, `${base}/actions/runs?per_page=100`, { signal }),
      githubRequest(token, `${base}/code-scanning/alerts?state=open&per_page=100`, { signal }),
    ])
    const unavailable = []
    if ([401, 403].includes(runsResult.response.status)) unavailable.push('Actions read access')
    if ([401, 403].includes(alertsResult.response.status)) unavailable.push('code-scanning alerts read access')
    if (!runsResult.response.ok && ![401, 403, 404].includes(runsResult.response.status)) unavailable.push(`workflow runs for ${repo.full_name} (HTTP ${runsResult.response.status})`)
    if (!alertsResult.response.ok && ![401, 403, 404].includes(alertsResult.response.status)) unavailable.push(`code-scanning alerts for ${repo.full_name} (HTTP ${alertsResult.response.status})`)

    const workflowRuns = (runsResult.response.ok && Array.isArray(runsResult.body?.workflow_runs) ? runsResult.body.workflow_runs : [])
      .filter((run) => /code\s*q(?:l|il)|code.?quality/i.test(`${run.name || ''} ${run.path || ''}`))
      .map((run) => ({
        id: run.id,
        repo: repo.full_name,
        workflow: run.name || 'CodeQL',
        status: run.status || 'unknown',
        conclusion: run.conclusion || null,
        branch: run.head_branch || '',
        commit: String(run.head_sha || '').slice(0, 7),
        url: run.html_url || repo.html_url,
        updatedAt: run.updated_at || run.created_at || new Date().toISOString(),
      }))

    const alerts = (alertsResult.response.ok && Array.isArray(alertsResult.body) ? alertsResult.body : []).map((alert) => ({
      id: alert.number,
      repo: repo.full_name,
      tool: alert.tool?.name || 'Code scanning',
      rule: alert.rule?.description || alert.rule?.id || 'Code scanning alert',
      severity: alert.rule?.security_severity_level || alert.rule?.severity || 'low',
      message: alert.most_recent_instance?.message?.text || alert.rule?.description || 'No alert description provided.',
      path: alert.most_recent_instance?.location?.path || 'Unknown file',
      line: alert.most_recent_instance?.location?.start_line || null,
      url: alert.html_url || repo.html_url,
      createdAt: alert.created_at || '',
    }))

    return { workflowRuns, alerts, unavailable }
  })

  return {
    workflowRuns: results.flatMap((result) => result.workflowRuns).sort((left, right) => right.updatedAt.localeCompare(left.updatedAt)),
    alerts: results.flatMap((result) => result.alerts),
    scannedRepositoryCount: scannedRepos.length,
    totalRepositoryCount: listed.repositories.length,
    unavailable: [...new Set(results.flatMap((result) => result.unavailable))],
    syncedAt: new Date().toISOString(),
  }
}

async function syncAzureData(token, organization, signal) {
  const projectsResult = await azureRequest(token, organization, '/_apis/projects?$top=1000&api-version=7.1', { signal })
  if (projectsResult.response.status === 401 || projectsResult.response.status === 203) {
    return { error: 'Azure DevOps rejected this PAT. Check the token and organization.', status: 401 }
  }
  if (!projectsResult.response.ok || !Array.isArray(projectsResult.body?.value)) {
    return { error: projectsResult.body?.message || `Could not list Azure DevOps projects (${projectsResult.response.status}).`, status: projectsResult.response.status || 502 }
  }

  const projects = projectsResult.body.value
  const projectResults = await mapWithLimit(projects, 5, async (project) => {
    const projectPath = `/${encodeURIComponent(project.name)}`
    const repositoriesResult = await azureRequest(token, organization, `${projectPath}/_apis/git/repositories?api-version=7.1`, { signal })
    const isIgnorableRepoProjectIssue = [400, 404].includes(repositoriesResult.response.status)
    if (isIgnorableRepoProjectIssue) {
      return { repositories: [] }
    }
    if (!repositoriesResult.response.ok || !Array.isArray(repositoriesResult.body?.value)) {
      const status = repositoriesResult.response.status
      if (status === 401 || status === 403) {
        return {
          repositories: [],
          warning: `Cannot read Git repositories in project ${project.name} (HTTP ${status}). Ensure the PAT has Code (Read) permission and your account has access to this project.`,
        }
      }
      const detail = repositoriesResult.body?.message
      return { repositories: [], warning: `Could not list repositories for project ${project.name} (HTTP ${status})${detail ? `: ${detail}` : '.'}` }
    }
    return { repositories: repositoriesResult.body.value.map((repository) => ({ ...repository, projectName: project.name, projectId: project.id })) }
  })
  const projectWarnings = [...new Set(projectResults.map((result) => result.warning).filter(Boolean))]
  const azureRepositories = projectResults.flatMap((result) => result.repositories)
  const prResults = await mapWithLimit(azureRepositories.slice(0, 100), 5, async (repository) => {
    const path = `/${encodeURIComponent(repository.projectId)}/_apis/git/repositories/${encodeURIComponent(repository.id)}/pullrequests?searchCriteria.status=active&$top=100&api-version=7.1`
    const result = await azureRequest(token, organization, path, { signal })
    if (!result.response.ok || !Array.isArray(result.body?.value)) {
      return { error: result.body?.message || `Could not list pull requests for ${repository.name}.`, pullRequests: [] }
    }
    return {
      pullRequests: result.body.value.map((pullRequest) => ({
        id: pullRequest.pullRequestId,
        number: pullRequest.pullRequestId,
        title: pullRequest.title,
        description: pullRequest.description || '',
        repo: repository.name,
        repositoryId: repository.id,
        project: repository.projectName,
        projectId: repository.projectId,
        organization,
        htmlUrl: pullRequest._links?.web?.href || repository.webUrl || repository.remoteUrl,
        author: pullRequest.createdBy?.displayName || 'Unknown',
        branch: String(pullRequest.sourceRefName || '').replace(/^refs\/heads\//, ''),
        createdAt: pullRequest.creationDate,
        status: pullRequest.status,
        isDraft: Boolean(pullRequest.isDraft),
        isBot: Boolean(pullRequest.createdBy?.isContainer) || /\[bot\]|\b(bot|build service|automation)\b/i.test(pullRequest.createdBy?.displayName || ''),
      })),
    }
  })

  const repositories = azureRepositories.map((repository) => ({
    id: repository.id,
    name: repository.name,
    fullName: `${repository.projectName}/${repository.name}`,
    owner: repository.projectName,
    url: repository.webUrl || repository.remoteUrl,
    private: true,
    language: 'Unknown',
    updatedAt: repository.project?.lastUpdateTime || repository.updatedDate || new Date().toISOString(),
    defaultBranch: String(repository.defaultBranch || 'main').replace(/^refs\/heads\//, ''),
    archived: Boolean(repository.isDisabled),
    fork: false,
    provider: 'Azure DevOps',
    project: repository.projectName,
  }))
  const pullRequests = prResults.flatMap((result) => result.pullRequests)
  const pullRequestError = prResults.find((result) => result.error)?.error

  return {
    organization,
    projects: projects.map((project) => ({ id: project.id, name: project.name, state: project.state })),
    repos: repositories,
    pullRequests,
    totalRepositoryCount: repositories.length,
    scannedRepositoryCount: Math.min(azureRepositories.length, 100),
    unavailable: [...projectWarnings, pullRequestError].filter(Boolean),
    syncedAt: new Date().toISOString(),
  }
}

function getEntraIdentity(request) {
  const principal = request.headers['x-ms-client-principal']
  if (typeof principal !== 'string' || !principal) return null
  try {
    const decoded = JSON.parse(Buffer.from(principal, 'base64').toString('utf8'))
    const claims = Array.isArray(decoded.claims) ? decoded.claims : []
    const claim = (type) => claims.find((item) => item.typ === type || item.typ?.endsWith(`/${type}`))?.val
    const objectId = claim('objectidentifier') || claim('oid')
    const tenantId = claim('tenantid') || claim('tid')
    const email = claim('preferred_username') || claim('email') || claim('upn')
    const name = claim('name') || email?.split('@')[0] || decoded.userDetails
    if (!objectId || !tenantId) return null
    return { objectId, tenantId, email: typeof email === 'string' ? email.trim().toLowerCase() : '', name: typeof name === 'string' ? name.trim() : 'Entra user' }
  } catch {
    return null
  }
}

async function getOrProvisionEntraUser(identity) {
  let user = database.prepare('SELECT id, username, email, password_hash, password_salt, groups, role, created_at FROM users WHERE entra_object_id = ?').get(identity.objectId)
  if (!user) {
    const email = identity.email
    if (email) user = database.prepare('SELECT id, username, email, password_hash, password_salt, groups, role, created_at FROM users WHERE email = ? COLLATE NOCASE').get(email)
  }
  if (user) {
    database.prepare('UPDATE users SET entra_object_id = ?, entra_tenant_id = ? WHERE id = ?').run(identity.objectId, identity.tenantId, user.id)
    return database.prepare('SELECT id, username, email, password_hash, password_salt, groups, role, created_at FROM users WHERE id = ?').get(user.id)
  }

  const baseName = (identity.name || identity.email?.split('@')[0] || 'entra-user').normalize('NFKC').replace(/[^A-Za-z0-9._-]/g, '.').replace(/\.+/g, '.').replace(/^\.|\.$/g, '').slice(0, 32)
  let username = baseName || 'entra-user'
  let suffix = 1
  while (database.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE').get(username)) {
    username = `${(baseName || 'entra-user').slice(0, 27)}-${suffix++}`
  }
  const email = identity.email || `${identity.objectId}@entra.local`
  if (database.prepare('SELECT id FROM users WHERE email = ? COLLATE NOCASE').get(email)) {
    throw new Error('An existing account uses this Entra email address.')
  }
  const salt = crypto.randomBytes(16).toString('hex')
  const hash = await passwordHash(crypto.randomBytes(32).toString('base64url'), salt)
  const id = crypto.randomUUID()
  database.prepare(`INSERT INTO users (id, username, email, password_hash, password_salt, groups, role, created_at, entra_object_id, entra_tenant_id)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(id, username, email, hash, salt, JSON.stringify(['engineering']), 'reader', Date.now(), identity.objectId, identity.tenantId)
  return database.prepare('SELECT id, username, email, password_hash, password_salt, groups, role, created_at FROM users WHERE id = ?').get(id)
}

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url || '/', `http://${request.headers.host || '127.0.0.1'}`)
  if (!url.pathname.startsWith('/api/')) {
    if (isProduction && existsSync(join(frontendRoot, 'index.html'))) {
      let requestedPath
      try {
        requestedPath = resolve(frontendRoot, `.${decodeURIComponent(url.pathname)}`)
      } catch {
        sendJson(response, 400, { error: 'Invalid path.' })
        return
      }
      if (requestedPath !== frontendRoot && !requestedPath.startsWith(`${frontendRoot}${sep}`)) {
        sendJson(response, 404, { error: 'Not found' })
        return
      }
      let filePath = requestedPath
      try {
        if (!statSync(filePath).isFile()) filePath = join(frontendRoot, 'index.html')
      } catch {
        filePath = join(frontendRoot, 'index.html')
      }
      const extension = extname(filePath).toLowerCase()
      response.writeHead(200, {
        'Content-Type': contentTypes[extension] || 'application/octet-stream',
        'Cache-Control': filePath.endsWith('.html') ? 'no-cache' : 'public, max-age=31536000, immutable',
        'X-Content-Type-Options': 'nosniff',
      })
      createReadStream(filePath).pipe(response)
      return
    }
    sendJson(response, 404, { error: 'Not found' })
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/signup') {
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Enter a username, email, and password.' })
      return
    }
    const username = typeof input.username === 'string' ? input.username.trim() : ''
    const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : ''
    const password = typeof input.password === 'string' ? input.password : ''
    if (!/^[A-Za-z0-9._-]{3,32}$/.test(username)) {
      sendJson(response, 400, { error: 'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.' })
      return
    }
    if (!validEmail(email)) {
      sendJson(response, 400, { error: 'Enter a valid email address for account recovery.' })
      return
    }
    if (password.length < 8 || password.length > 128) {
      sendJson(response, 400, { error: 'Password must be between 8 and 128 characters.' })
      return
    }
    if (rateLimited(`signup:${request.socket.remoteAddress || 'local'}`, 8, 60 * 60 * 1000)) {
      sendJson(response, 429, { error: 'Too many account creation attempts. Try again later.' })
      return
    }
    try {
      const salt = crypto.randomBytes(16).toString('hex')
      const hash = await passwordHash(password, salt)
      const user = { id: crypto.randomUUID(), username, email }
      database.prepare('INSERT INTO users (id, username, email, password_hash, password_salt, groups, role, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
        .run(user.id, user.username, user.email, hash, salt, JSON.stringify(['engineering']), 'reader', Date.now())
      sendJson(response, 201, { message: 'Account is created successfully' })
    } catch (error) {
      if (String(error?.code || '').includes('CONSTRAINT') || String(error?.message || '').includes('UNIQUE constraint failed')) {
        sendJson(response, 409, { error: 'That username or email is already registered.' })
      } else {
        sendJson(response, 500, { error: 'Could not create this account.' })
      }
    }
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/login') {
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Enter your username or email and password.' })
      return
    }
    const identifierValue = typeof input.identifier === 'string' ? input.identifier : input.username
    const identifier = typeof identifierValue === 'string' ? identifierValue.trim() : ''
    const password = typeof input.password === 'string' ? input.password : ''
    if (!identifier || identifier.length > 254 || !password || password.length > 128) {
      sendJson(response, 400, { error: 'Enter your username or email and password.' })
      return
    }
    if (rateLimited(`login:${request.socket.remoteAddress || 'local'}`, 12, 15 * 60 * 1000)) {
      sendJson(response, 429, { error: 'Too many sign-in attempts. Try again later.' })
      return
    }
    const user = database.prepare('SELECT id, username, email, password_hash, password_salt FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE').get(identifier, identifier)
    const salt = user?.password_salt || 'devsecops-copilot-dummy-salt'
    const hash = await passwordHash(password, salt)
    if (!user || !hashesMatch(hash, user.password_hash)) {
      sendJson(response, 401, { error: 'Username or password is incorrect.' })
      return
    }
    createAccountSession(response, user)
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/password-reset/request') {
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Enter the email address on your account.' })
      return
    }
    const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : ''
    if (!validEmail(email)) {
      sendJson(response, 400, { error: 'Enter a valid email address.' })
      return
    }
    if (rateLimited(`reset:${request.socket.remoteAddress || 'local'}`, 5, 15 * 60 * 1000)) {
      sendJson(response, 429, { error: 'Too many reset requests. Try again later.' })
      return
    }
    const mailConfig = getMailTransport()
    if (!mailConfig) {
      sendJson(response, 503, { error: 'Password reset email is not configured on this server.' })
      return
    }
    let user
    try {
      user = database.prepare('SELECT id, username, email FROM users WHERE email = ? COLLATE NOCASE').get(email)
    } catch {
      sendJson(response, 500, { error: 'Could not process this reset request.' })
      return
    }
    const genericMessage = 'If an account exists for that email, a reset PIN has been sent.'
    if (!user) {
      sendJson(response, 200, { message: genericMessage })
      return
    }
    const previous = database.prepare('SELECT sent_at FROM password_resets WHERE user_id = ?').get(user.id)
    if (previous && Date.now() - previous.sent_at < resetCooldown) {
      sendJson(response, 200, { message: genericMessage })
      return
    }
    const pin = String(crypto.randomInt(0, 10000)).padStart(4, '0')
    let hashedPin
    try { hashedPin = pinHash(user.id, pin) } catch {
      sendJson(response, 503, { error: 'Password reset is not configured on this server.' })
      return
    }
    const now = Date.now()
    database.prepare(`INSERT INTO password_resets (user_id, pin_hash, expires_at, attempts, sent_at) VALUES (?, ?, ?, 0, ?)
      ON CONFLICT(user_id) DO UPDATE SET pin_hash=excluded.pin_hash, expires_at=excluded.expires_at, attempts=0, sent_at=excluded.sent_at`)
      .run(user.id, hashedPin, now + resetLifetime, now)
    try {
      await mailConfig.transport.sendMail({
        from: mailConfig.from,
        to: user.email,
        subject: 'Your DevSecOps Copilot password reset PIN',
        text: `Hello ${user.username},\n\nYour password reset PIN is ${pin}. It expires in 10 minutes and can only be used once. If you did not request this, you can ignore this email.`,
      })
      sendJson(response, 200, { message: genericMessage })
    } catch {
      database.prepare('DELETE FROM password_resets WHERE user_id = ?').run(user.id)
      sendJson(response, 502, { error: 'Could not send the reset email. Check the email server settings and try again.' })
    }
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/password-reset/confirm') {
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Enter your email, 4-digit PIN, and new password.' })
      return
    }
    const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : ''
    const pin = typeof input.pin === 'string' ? input.pin.trim() : ''
    const password = typeof input.password === 'string' ? input.password : ''
    if (!validEmail(email) || !/^\d{4}$/.test(pin) || password.length < 8 || password.length > 128) {
      sendJson(response, 400, { error: 'Enter a valid email, 4-digit PIN, and password of at least 8 characters.' })
      return
    }
    const user = database.prepare('SELECT id FROM users WHERE email = ? COLLATE NOCASE').get(email)
    const reset = user ? database.prepare('SELECT pin_hash, expires_at, attempts FROM password_resets WHERE user_id = ?').get(user.id) : null
    if (!user || !reset || reset.expires_at <= Date.now() || reset.attempts >= maxResetAttempts) {
      if (user) database.prepare('DELETE FROM password_resets WHERE user_id = ?').run(user.id)
      sendJson(response, 400, { error: 'That PIN is invalid or expired. Request a new one.' })
      return
    }
    const nextAttempt = reset.attempts + 1
    database.prepare('UPDATE password_resets SET attempts = ? WHERE user_id = ?').run(nextAttempt, user.id)
    let expectedPin
    try { expectedPin = pinHash(user.id, pin) } catch {
      sendJson(response, 503, { error: 'Password reset is not configured on this server.' })
      return
    }
    if (!hashesMatch(expectedPin, reset.pin_hash)) {
      if (nextAttempt >= maxResetAttempts) database.prepare('DELETE FROM password_resets WHERE user_id = ?').run(user.id)
      sendJson(response, 400, { error: 'That PIN is invalid or expired. Request a new one.' })
      return
    }
    database.prepare('DELETE FROM password_resets WHERE user_id = ?').run(user.id)
    const salt = crypto.randomBytes(16).toString('hex')
    const hash = await passwordHash(password, salt)
    database.prepare('UPDATE users SET password_hash = ?, password_salt = ? WHERE id = ?').run(hash, salt, user.id)
    for (const [id, session] of sessions) {
      if (session.accountId === user.id) sessions.delete(id)
    }
    sendJson(response, 200, { message: 'Password reset complete. Sign in with your new password.' })
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/users') {
    const session = getSession(request)
    if (!session) {
      sendJson(response, 401, { error: 'Sign in to view user profiles.' })
      return
    }
    const rows = database.prepare('SELECT id, username, email, groups, role FROM users ORDER BY username COLLATE NOCASE').all()
    sendJson(response, 200, {
      users: rows.map((row) => ({ id: row.id, username: row.username, email: row.email, groups: parseUserGroups(row.groups), role: row.role || 'reader' })),
    })
    return
  }

  if (request.method === 'DELETE' && url.pathname.startsWith('/api/users/')) {
    const session = getSession(request)
    if (!session) {
      sendJson(response, 401, { error: 'Sign in to delete user profiles.' })
      return
    }
    const segments = url.pathname.split('/').filter(Boolean)
    if (segments.length !== 3) {
      sendJson(response, 400, { error: 'Invalid user deletion request.' })
      return
    }
    const targetId = segments[2]
    const target = database.prepare('SELECT id, username FROM users WHERE id = ?').get(targetId)
    if (!target) {
      sendJson(response, 404, { error: 'User not found.' })
      return
    }
    database.prepare('DELETE FROM users WHERE id = ?').run(targetId)
    for (const [id, activeSession] of sessions) {
      if (activeSession.accountId === targetId) sessions.delete(id)
    }
    sendJson(response, 200, { success: true, deletedId: targetId, username: target.username })
    return
  }

  if (request.method === 'POST' && url.pathname.startsWith('/api/users/') && url.pathname.endsWith('/role')) {
    const session = getSession(request)
    if (!session) {
      sendJson(response, 401, { error: 'Sign in to manage user roles.' })
      return
    }
    const targetId = url.pathname.split('/')[2]
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Provide a role value.' })
      return
    }
    const role = typeof input.role === 'string' ? input.role.trim().toLowerCase() : ''
    if (!['reader', 'admin'].includes(role)) {
      sendJson(response, 400, { error: 'Role must be reader or admin.' })
      return
    }
    const target = database.prepare('SELECT id FROM users WHERE id = ?').get(targetId)
    if (!target) {
      sendJson(response, 404, { error: 'User not found.' })
      return
    }
    database.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, targetId)
    sendJson(response, 200, { success: true, role })
    return
  }

  if (request.method === 'POST' && url.pathname.startsWith('/api/users/') && url.pathname.endsWith('/username')) {
    const session = getSession(request)
    if (!session) {
      sendJson(response, 401, { error: 'Sign in to update user names.' })
      return
    }
    const targetId = url.pathname.split('/')[2]
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Provide a new username.' })
      return
    }
    const username = typeof input.username === 'string' ? input.username.trim() : ''
    if (!/^[A-Za-z0-9._-]{3,32}$/.test(username)) {
      sendJson(response, 400, { error: 'Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens.' })
      return
    }
    const target = database.prepare('SELECT id FROM users WHERE id = ?').get(targetId)
    if (!target) {
      sendJson(response, 404, { error: 'User not found.' })
      return
    }
    try {
      database.prepare('UPDATE users SET username = ? WHERE id = ?').run(username, targetId)
      sendJson(response, 200, { success: true, username })
    } catch (error) {
      if (String(error?.message || '').includes('UNIQUE')) {
        sendJson(response, 409, { error: 'That username is already registered.' })
      } else {
        sendJson(response, 500, { error: 'Could not update this username.' })
      }
    }
    return
  }

  if (request.method === 'POST' && url.pathname.startsWith('/api/users/') && url.pathname.endsWith('/reset-password')) {
    const session = getSession(request)
    if (!session) {
      sendJson(response, 401, { error: 'Sign in to reset a password.' })
      return
    }
    const targetId = url.pathname.split('/')[2]
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Provide a new password.' })
      return
    }
    const password = typeof input.password === 'string' ? input.password : ''
    if (password.length < 8 || password.length > 128) {
      sendJson(response, 400, { error: 'Password must be between 8 and 128 characters.' })
      return
    }
    const target = database.prepare('SELECT id FROM users WHERE id = ?').get(targetId)
    if (!target) {
      sendJson(response, 404, { error: 'User not found.' })
      return
    }
    const salt = crypto.randomBytes(16).toString('hex')
    const hash = await passwordHash(password, salt)
    database.prepare('UPDATE users SET password_hash = ?, password_salt = ? WHERE id = ?').run(hash, salt, targetId)
    sendJson(response, 200, { success: true })
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/auth/logout') {
    const id = cookiesFrom(request)[sessionCookie]
    if (id) sessions.delete(id)
    clearSessionCookie(response)
    response.writeHead(204, { 'Cache-Control': 'no-store' })
    response.end()
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/github/connect') {
    const sessionId = cookiesFrom(request)[sessionCookie]
    const session = getSession(request)
    const registeredAccount = session?.accountId
      ? database.prepare('SELECT id FROM users WHERE id = ?').get(session.accountId)
      : null
    if (!sessionId || !session || !registeredAccount) {
      sendJson(response, 401, { error: 'Create an account and sign in before connecting GitHub.' })
      return
    }
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Provide a GitHub personal access token.' })
      return
    }
    const token = typeof input.token === 'string' ? input.token.trim() : ''
    if (!token || token.length > 512 || !/^(github_pat_|ghp_)[A-Za-z0-9_]+$/.test(token)) {
      sendJson(response, 400, { error: 'That does not look like a GitHub personal access token.' })
      return
    }
    try {
      const { response: githubResponse, body: profile } = await githubRequest(token, '/user')
      if (githubResponse.status === 401) {
        sendJson(response, 401, { error: 'GitHub rejected this token. Check it and try again.' })
        return
      }
      if (!githubResponse.ok || !profile?.id || !profile?.login) {
        sendJson(response, githubResponse.status || 502, { error: 'GitHub could not verify this account.' })
        return
      }
      saveProviderCredential(session.accountId, 'github', token, {
        profile: { id: profile.id, login: profile.login, name: profile.name || profile.login, avatarUrl: profile.avatar_url },
      })
      session.token = token
      session.githubUser = { id: profile.id, login: profile.login, name: profile.name || profile.login, avatarUrl: profile.avatar_url }
      session.expiresAt = Date.now() + sessionLifetime
      sessions.set(sessionId, session)
      setSessionCookie(response, sessionId)
      sendJson(response, 200, { githubUser: session.githubUser })
    } catch (error) {
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'GitHub did not respond in time. Try again.' : 'Could not reach GitHub to verify this token.' })
    }
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/sonarcloud/connect') {
    const sessionId = cookiesFrom(request)[sessionCookie]
    const session = getSession(request)
    const registeredAccount = session?.accountId ? database.prepare('SELECT id FROM users WHERE id = ?').get(session.accountId) : null
    if (!sessionId || !session || !registeredAccount) {
      sendJson(response, 401, { error: 'Sign in before connecting SonarCloud.' })
      return
    }
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Enter the SonarCloud organization, project key, and user token.' })
      return
    }
    const organization = typeof input.organization === 'string' ? input.organization.trim() : ''
    const projectKey = typeof input.projectKey === 'string' ? input.projectKey.trim() : ''
    const token = typeof input.token === 'string' ? input.token.trim() : ''
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{1,99}$/.test(organization) || !/^[A-Za-z0-9_.:-]{1,255}$/.test(projectKey) || token.length < 8 || token.length > 512 || /\s/.test(token)) {
      sendJson(response, 400, { error: 'Enter a valid SonarCloud organization, project key, and user token.' })
      return
    }
    const credentials = { organization, projectKey, token }
    try {
      const data = await syncSonarCloudData(credentials)
      if (data.error) {
        sendJson(response, data.status, { error: data.error })
        return
      }
      const savedConfiguration = { organization, projectKey, projectName: data.projectName }
      saveProviderCredential(session.accountId, 'sonarcloud', token, savedConfiguration)
      session.sonarCloud = { token, ...savedConfiguration }
      session.expiresAt = Date.now() + sessionLifetime
      sessions.set(sessionId, session)
      setSessionCookie(response, sessionId)
      sendJson(response, 200, data)
    } catch (error) {
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'SonarCloud did not respond in time.' : 'Could not reach SonarCloud.' })
    }
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/sonarcloud/data') {
    const session = getSession(request)
    if (!session?.sonarCloud) {
      sendJson(response, 401, { error: 'SonarCloud is not connected.' })
      return
    }
    try {
      const data = await syncSonarCloudData(session.sonarCloud)
      if (data.error) {
        sendJson(response, data.status, { error: data.error })
        return
      }
      sendJson(response, 200, data)
    } catch (error) {
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'SonarCloud did not respond in time.' : 'Could not load SonarCloud quality results.' })
    }
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/sonarcloud/disconnect') {
    const session = getSession(request)
    if (!session?.sonarCloud) {
      sendJson(response, 401, { error: 'SonarCloud is not connected.' })
      return
    }
    database.prepare('DELETE FROM provider_credentials WHERE account_id = ? AND provider = ?').run(session.accountId, 'sonarcloud')
    delete session.sonarCloud
    sendJson(response, 200, { connected: false })
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/azure/connect') {
    const sessionId = cookiesFrom(request)[sessionCookie]
    const session = getSession(request)
    const registeredAccount = session?.accountId
      ? database.prepare('SELECT id FROM users WHERE id = ?').get(session.accountId)
      : null
    if (!sessionId || !session || !registeredAccount) {
      sendJson(response, 401, { error: 'Sign in to DevSecOps Copilot before connecting Azure DevOps.' })
      return
    }
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Enter your Azure DevOps organization and personal access token.' })
      return
    }
    const organization = typeof input.organization === 'string' ? input.organization.trim() : ''
    const token = typeof input.token === 'string' ? input.token.trim() : ''
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(organization)) {
      sendJson(response, 400, { error: 'Enter a valid Azure DevOps organization name.' })
      return
    }
    if (token.length < 20 || token.length > 256 || /\s/.test(token)) {
      sendJson(response, 400, { error: 'Enter a valid Azure DevOps personal access token.' })
      return
    }
    try {
      const { response: projectsResponse, body } = await azureRequest(token, organization, '/_apis/projects?$top=1&api-version=7.1')
      if (projectsResponse.status === 401 || projectsResponse.status === 203) {
        sendJson(response, 401, { error: 'Azure DevOps rejected this PAT or organization. Check both and try again.' })
        return
      }
      if (!projectsResponse.ok || !Array.isArray(body?.value)) {
        sendJson(response, projectsResponse.status || 502, { error: body?.message || 'Could not verify access to this Azure DevOps organization.' })
        return
      }
      let reviewerId
      try {
        const { response: profileResponse, body: profile } = await azureRequest(token, organization, '/_apis/connectionData?connectOptions=1&lastChangeId=-1&lastChangeId64=-1&api-version=7.1-preview.1')
        if (profileResponse.ok && /^[\da-f-]{36}$/i.test(profile?.authenticatedUser?.id || '')) reviewerId = profile.authenticatedUser.id
      } catch {
        reviewerId = undefined
      }
      saveProviderCredential(session.accountId, 'azure', token, { organization, reviewerId })
      session.azureDevOps = { token, organization, reviewerId }
      session.expiresAt = Date.now() + sessionLifetime
      sessions.set(sessionId, session)
      setSessionCookie(response, sessionId)
      sendJson(response, 200, { organization, projectCount: body.count ?? body.value.length })
    } catch (error) {
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'Azure DevOps did not respond in time.' : 'Could not reach Azure DevOps to verify this token.' })
    }
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/azure-resources/connect') {
    const sessionId = cookiesFrom(request)[sessionCookie]
    const session = getSession(request)
    const registeredAccount = session?.accountId
      ? database.prepare('SELECT id FROM users WHERE id = ?').get(session.accountId)
      : null
    if (!sessionId || !session || !registeredAccount) {
      sendJson(response, 401, { error: 'Sign in before connecting an Azure subscription.' })
      return
    }
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Enter the Azure tenant, client, subscription IDs, and client secret.' })
      return
    }
    const credentials = {
      tenantId: typeof input.tenantId === 'string' ? input.tenantId.trim() : '',
      clientId: typeof input.clientId === 'string' ? input.clientId.trim() : '',
      subscriptionId: typeof input.subscriptionId === 'string' ? input.subscriptionId.trim() : '',
      clientSecret: typeof input.clientSecret === 'string' ? input.clientSecret : '',
    }
    const uuidPattern = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i
    if (!uuidPattern.test(credentials.tenantId) || !uuidPattern.test(credentials.clientId) || !uuidPattern.test(credentials.subscriptionId) || credentials.clientSecret.length < 8 || credentials.clientSecret.length > 4096) {
      sendJson(response, 400, { error: 'Provide valid Azure tenant, client, and subscription IDs plus a client secret.' })
      return
    }
    try {
      const inventory = await loadAzureResourceInventory(credentials)
      const savedCredentials = { ...credentials }
      const configuration = { subscriptionName: inventory.subscription.name }
      saveProviderCredential(session.accountId, 'azure-resource-manager', JSON.stringify(savedCredentials), configuration)
      session.azureResourceManager = { ...savedCredentials, ...configuration }
      session.expiresAt = Date.now() + sessionLifetime
      sessions.set(sessionId, session)
      setSessionCookie(response, sessionId)
      sendJson(response, 200, inventory)
    } catch (error) {
      sendJson(response, error?.status || 502, { error: error instanceof Error ? error.message : 'Could not connect to the Azure subscription.' })
    }
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/azure-resources/data') {
    const session = getSession(request)
    if (!session?.azureResourceManager) {
      sendJson(response, 401, { error: 'Connect an Azure subscription to load live resources.' })
      return
    }
    try {
      const inventory = await loadAzureResourceInventory(session.azureResourceManager)
      session.azureResourceManager.subscriptionName = inventory.subscription.name
      sessions.set(cookiesFrom(request)[sessionCookie], session)
      sendJson(response, 200, inventory)
    } catch (error) {
      sendJson(response, error?.status || 502, { error: error instanceof Error ? error.message : 'Could not load Azure subscription resources.' })
    }
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/azure-resources/disconnect') {
    const session = getSession(request)
    if (!session?.azureResourceManager) {
      sendJson(response, 401, { error: 'No Azure subscription is connected.' })
      return
    }
    database.prepare('DELETE FROM provider_credentials WHERE account_id = ? AND provider = ?').run(session.accountId, 'azure-resource-manager')
    delete session.azureResourceManager
    sendJson(response, 200, { connected: false })
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/azure/disconnect') {
    const session = getSession(request)
    if (!session?.azureDevOps) {
      sendJson(response, 401, { error: 'Azure DevOps is not connected.' })
      return
    }
    database.prepare('DELETE FROM provider_credentials WHERE account_id = ? AND provider = ?').run(session.accountId, 'azure')
    delete session.azureDevOps
    sendJson(response, 200, { connected: false })
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/azure/data') {
    const session = getSession(request)
    if (!session?.azureDevOps) {
      sendJson(response, 401, { error: 'Azure DevOps is not connected. Connect an organization and PAT.' })
      return
    }
    const scanSignal = scanSignalFor(response)
    try {
      const data = await syncAzureData(session.azureDevOps.token, session.azureDevOps.organization, scanSignal)
      if (data.error) {
        sendJson(response, data.status, { error: data.error })
        return
      }
      sendJson(response, 200, { ...data })
    } catch (error) {
      if (scanSignal.aborted) return
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'Azure DevOps took too long to return repository data.' : 'Could not load live data from Azure DevOps.' })
    }
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/azure/review') {
    const session = getSession(request)
    if (!session?.azureDevOps) {
      sendJson(response, 401, { error: 'Azure DevOps is not connected.' })
      return
    }
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Provide the Azure project, repository, pull request, and decision.' })
      return
    }
    const projectId = typeof input.projectId === 'string' ? input.projectId : ''
    const repositoryId = typeof input.repositoryId === 'string' ? input.repositoryId : ''
    const pullRequestId = Number(input.pullRequestId)
    const vote = input.decision === 'Approved' ? 10 : input.decision === 'Changes requested' ? -10 : null
    if (!/^[\da-f-]{36}$/i.test(projectId) || !/^[\da-f-]{36}$/i.test(repositoryId) || !Number.isSafeInteger(pullRequestId) || vote === null) {
      sendJson(response, 400, { error: 'Invalid Azure DevOps pull request review details.' })
      return
    }
    if (!session.azureDevOps.reviewerId) {
      sendJson(response, 403, { error: 'This Azure DevOps connection cannot identify a reviewer. Reconnect with Code: Read & write permission.' })
      return
    }
    try {
      const reviewerPath = `/${encodeURIComponent(projectId)}/_apis/git/repositories/${encodeURIComponent(repositoryId)}/pullRequests/${pullRequestId}/reviewers/${encodeURIComponent(session.azureDevOps.reviewerId)}?api-version=7.1`
      let { response: reviewResponse, body } = await azureRequest(session.azureDevOps.token, session.azureDevOps.organization, reviewerPath, {
        method: 'PUT',
        body: JSON.stringify({ vote }),
      })

      if (!reviewResponse.ok && [404, 422].includes(reviewResponse.status)) {
        const addReviewerPath = `/${encodeURIComponent(projectId)}/_apis/git/repositories/${encodeURIComponent(repositoryId)}/pullRequests/${pullRequestId}/reviewers?api-version=7.1`
        const addReviewerResult = await azureRequest(session.azureDevOps.token, session.azureDevOps.organization, addReviewerPath, {
          method: 'POST',
          body: JSON.stringify({ reviewers: [{ id: session.azureDevOps.reviewerId, vote }] }),
        })
        reviewResponse = addReviewerResult.response
        body = addReviewerResult.body
      }

      if (!reviewResponse.ok) {
        sendJson(response, reviewResponse.status, { error: body?.message || `Azure DevOps rejected the review (${reviewResponse.status}).` })
        return
      }
      sendJson(response, 200, { ok: true, vote: body?.vote ?? vote })
    } catch (error) {
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'Azure DevOps did not respond in time.' : 'Could not send this review to Azure DevOps.' })
    }
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/session') {
    let session = getSession(request)
    if (!session) {
      const identity = getEntraIdentity(request)
      if (identity) {
        try {
          const user = await getOrProvisionEntraUser(identity)
          const id = crypto.randomBytes(32).toString('base64url')
          const credentials = loadProviderCredentials(user.id)
          session = { user: publicAccount(user), accountId: user.id, expiresAt: Date.now() + sessionLifetime }
          if (credentials.github) {
            session.token = credentials.github.token
            session.githubUser = credentials.github.profile
          }
          if (credentials.azureDevOps) session.azureDevOps = credentials.azureDevOps
          if (credentials.azureResourceManager) session.azureResourceManager = credentials.azureResourceManager
          if (credentials.sonarCloud) session.sonarCloud = credentials.sonarCloud
          sessions.set(id, session)
          setSessionCookie(response, id)
        } catch {
          clearSessionCookie(response)
          sendJson(response, 200, { user: null })
          return
        }
      }
    }
    if (!session) {
      clearSessionCookie(response)
      sendJson(response, 200, { user: null })
      return
    }
    sendJson(response, 200, {
      user: session.user,
      authProvider: session.entraIdentity ? 'entra' : 'local',
      githubConnected: Boolean(session.token),
      azureConnected: Boolean(session.azureDevOps),
      azureOrganization: session.azureDevOps?.organization || null,
      ...(session.sonarCloud ? { sonarCloudConnected: true, sonarCloudOrganization: session.sonarCloud.organization, sonarCloudProjectKey: session.sonarCloud.projectKey, sonarCloudProjectName: session.sonarCloud.projectName } : {}),
      ...(session.azureResourceManager ? { azureResourceManagerConnected: true, azureSubscriptionName: session.azureResourceManager.subscriptionName } : {}),
    })
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/github/disconnect') {
    const id = cookiesFrom(request)[sessionCookie]
    const session = id ? getSession(request) : null
    if (session) {
      database.prepare('DELETE FROM provider_credentials WHERE account_id = ? AND provider = ?').run(session.accountId, 'github')
      delete session.token
      delete session.githubUser
      sessions.set(id, session)
    } else if (id) {
      sessions.delete(id)
      clearSessionCookie(response)
    }
    response.writeHead(204, { 'Cache-Control': 'no-store' })
    response.end()
    return
  }

  if (request.method === 'POST' && url.pathname === '/api/github/review') {
    const session = getSession(request)
    if (!session) {
      sendJson(response, 401, { error: 'GitHub session expired. Connect your account again.' })
      return
    }
    let input
    try { input = await readJson(request) } catch {
      sendJson(response, 400, { error: 'Provide a repository, pull request number, and decision.' })
      return
    }
    const repository = typeof input.repository === 'string' ? input.repository : ''
    const pullNumber = Number(input.pullNumber)
    const event = input.decision === 'Approved' ? 'APPROVE' : input.decision === 'Changes requested' ? 'REQUEST_CHANGES' : ''
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository) || !Number.isSafeInteger(pullNumber) || pullNumber < 1 || !event) {
      sendJson(response, 400, { error: 'Invalid pull request review details.' })
      return
    }
    try {
      const reviewPath = `/repos/${repository.split('/').map(encodeURIComponent).join('/')}/pulls/${pullNumber}/reviews`
      let { response: githubResponse, body } = await githubRequest(session.token, reviewPath, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event }),
      })

      if (!githubResponse.ok && githubResponse.status === 422) {
        const existingReviews = await githubRequest(session.token, reviewPath)
        const currentUser = session.githubUser?.login || session.user?.login || session.user?.username || session.user?.name
        const existingReview = Array.isArray(existingReviews.body)
          ? existingReviews.body.find((review) => review?.user?.login === currentUser)
          : null

        if (existingReview) {
          const updateReview = await githubRequest(session.token, `${reviewPath}/${existingReview.id}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ event }),
          })
          if (updateReview.response.ok) {
            sendJson(response, 200, { ok: true, state: updateReview.body?.state || event.toLowerCase() })
            return
          }
          githubResponse = updateReview.response
          body = updateReview.body
        }
      }

      if (!githubResponse.ok) {
        sendJson(response, githubResponse.status, { error: body?.message || `GitHub rejected the review (${githubResponse.status}).` })
        return
      }
      sendJson(response, 200, { ok: true, state: body?.state || event.toLowerCase() })
    } catch (error) {
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'GitHub did not respond in time.' : 'Could not send this review to GitHub.' })
    }
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/github/data') {
    const session = getSession(request)
    if (!session) {
      sendJson(response, 401, { error: 'GitHub session expired. Connect your account again.' })
      return
    }
    const scanSignal = scanSignalFor(response)
    try {
      const data = await syncGitHubData(session.token, scanSignal)
      if (data.error) {
        if (data.status === 401) {
          sessions.delete(cookiesFrom(request)[sessionCookie])
          clearSessionCookie(response)
        }
        sendJson(response, data.status, { error: data.error })
        return
      }
      sendJson(response, 200, { user: session.user, ...data })
    } catch (error) {
      if (scanSignal.aborted) return
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'GitHub took too long to return repository data.' : 'Could not load live data from GitHub.' })
    }
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/github/code-quality') {
    const session = getSession(request)
    if (!session?.token) {
      sendJson(response, 401, { error: 'Connect GitHub before loading CodeQL results.' })
      return
    }
    const scanSignal = scanSignalFor(response)
    try {
      const data = await syncGitHubCodeQuality(session.token, scanSignal)
      if (data.error) {
        if (data.status === 401) {
          sessions.delete(cookiesFrom(request)[sessionCookie])
          clearSessionCookie(response)
        }
        sendJson(response, data.status, { error: data.error })
        return
      }
      sendJson(response, 200, data)
    } catch (error) {
      if (scanSignal.aborted) return
      sendJson(response, 502, { error: error instanceof Error && error.name === 'TimeoutError' ? 'GitHub took too long to return CodeQL results.' : 'Could not load CodeQL results from GitHub.' })
    }
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/auth/entra/start') {
    const tenantId = process.env.ENTRA_TENANT_ID || ''
    const clientId = process.env.ENTRA_CLIENT_ID || ''
    const clientSecret = process.env.ENTRA_CLIENT_SECRET || ''
    const frontend = process.env.APP_ORIGIN || `http://127.0.0.1:${process.env.VITE_PORT || 5173}`
    const frontendWithError = (message) => {
      const target = new URL(frontend)
      target.searchParams.set('entra_error', message)
      return target.toString()
    }
    if (!/^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i.test(tenantId) || !clientId || !clientSecret) {
      response.writeHead(302, { Location: frontendWithError('Configure ENTRA_TENANT_ID, ENTRA_CLIENT_ID, and ENTRA_CLIENT_SECRET in .env to enable Microsoft sign-in.'), 'Cache-Control': 'no-store' })
      response.end()
      return
    }

    const state = crypto.randomBytes(32).toString('base64url')
    const verifier = crypto.randomBytes(32).toString('base64url')
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url')
    const redirectUri = process.env.ENTRA_REDIRECT_URI || `http://127.0.0.1:${port}/api/auth/entra/callback`
    entraLoginAttempts.set(state, { verifier, expiresAt: Date.now() + entraStateLifetime })
    appendCookie(response, `devsecops_entra_state=${state}; HttpOnly; SameSite=Lax; Path=/api/auth/entra; Max-Age=${Math.floor(entraStateLifetime / 1000)}${isProduction ? '; Secure' : ''}`)

    const authorizeUrl = new URL(`https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/authorize`)
    authorizeUrl.search = new URLSearchParams({
      client_id: clientId,
      response_type: 'code',
      redirect_uri: redirectUri,
      response_mode: 'query',
      scope: 'openid profile email https://graph.microsoft.com/User.Read',
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    }).toString()
    response.writeHead(302, { Location: authorizeUrl.toString(), 'Cache-Control': 'no-store' })
    response.end()
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/auth/entra/callback') {
    const frontend = process.env.APP_ORIGIN || `http://127.0.0.1:${process.env.VITE_PORT || 5173}`
    const frontendWithError = (message) => {
      const target = new URL(frontend)
      target.searchParams.set('entra_error', message)
      return target.toString()
    }
    const state = url.searchParams.get('state') || ''
    const attempt = entraLoginAttempts.get(state)
    const stateCookie = cookiesFrom(request).devsecops_entra_state
    const clearStateCookie = () => appendCookie(response, `devsecops_entra_state=; HttpOnly; SameSite=Lax; Path=/api/auth/entra; Max-Age=0${isProduction ? '; Secure' : ''}`)
    if (!state || stateCookie !== state || !attempt || attempt.expiresAt <= Date.now()) {
      if (state) entraLoginAttempts.delete(state)
      clearStateCookie()
      response.writeHead(302, { Location: frontendWithError('Microsoft sign-in expired or could not be verified. Please try again.'), 'Cache-Control': 'no-store' })
      response.end()
      return
    }
    entraLoginAttempts.delete(state)
    clearStateCookie()
    if (url.searchParams.has('error')) {
      response.writeHead(302, { Location: frontendWithError('Microsoft sign-in was cancelled or rejected.'), 'Cache-Control': 'no-store' })
      response.end()
      return
    }

    try {
      const tenantId = process.env.ENTRA_TENANT_ID || ''
      const clientId = process.env.ENTRA_CLIENT_ID || ''
      const clientSecret = process.env.ENTRA_CLIENT_SECRET || ''
      const redirectUri = process.env.ENTRA_REDIRECT_URI || `http://127.0.0.1:${port}/api/auth/entra/callback`
      const tokenResponse = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(tenantId)}/oauth2/v2.0/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: clientId,
          client_secret: clientSecret,
          grant_type: 'authorization_code',
          code: url.searchParams.get('code') || '',
          redirect_uri: redirectUri,
          code_verifier: attempt.verifier,
          scope: 'openid profile email https://graph.microsoft.com/User.Read',
        }),
        signal: AbortSignal.timeout(15000),
      })
      const tokens = await tokenResponse.json().catch(() => ({}))
      if (!tokenResponse.ok || typeof tokens.access_token !== 'string') throw new Error('Microsoft token exchange failed.')

      const profileResponse = await fetch('https://graph.microsoft.com/v1.0/me?$select=id,displayName,mail,userPrincipalName', {
        headers: { Authorization: `Bearer ${tokens.access_token}`, Accept: 'application/json' },
        signal: AbortSignal.timeout(15000),
      })
      const profile = await profileResponse.json().catch(() => ({}))
      if (!profileResponse.ok || typeof profile.id !== 'string') throw new Error('Microsoft profile lookup failed.')

      const user = await getOrProvisionEntraUser({
        objectId: profile.id,
        tenantId,
        email: typeof profile.mail === 'string' ? profile.mail : typeof profile.userPrincipalName === 'string' ? profile.userPrincipalName : '',
        name: typeof profile.displayName === 'string' ? profile.displayName : profile.userPrincipalName || 'Entra user',
      })
      createAccountSession(response, user, 200, frontend)
    } catch {
      response.writeHead(302, { Location: frontendWithError('Microsoft could not complete sign-in. Check the Entra app registration and try again.'), 'Cache-Control': 'no-store' })
      response.end()
    }
    return
  }

  if (request.method === 'GET' && url.pathname === '/api/auth/entra') {
    const identity = getEntraIdentity(request)
    if (!identity) {
      sendJson(response, 401, { error: 'Microsoft Entra sign-in is unavailable. Configure App Service Authentication.' })
      return
    }
    try {
      const user = await getOrProvisionEntraUser(identity)
      createAccountSession(response, user)
    } catch (error) {
      sendJson(response, 409, { error: error instanceof Error ? error.message : 'Could not link this Microsoft Entra account.' })
    }
    return
  }

  sendJson(response, 404, { error: 'Not found' })
})

const host = isProduction ? '0.0.0.0' : '127.0.0.1'
server.listen(port, host, () => {
  console.log(`GitHub API proxy listening on http://${host}:${port}`)
})
