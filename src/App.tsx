import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  Activity, AlertTriangle, ArrowDown, ArrowRight, ArrowUpRight, Bell,
  Bot, Check, ChevronDown, ChevronRight, CircleHelp, Clock3, Cloud, Code2, Download, KeyRound, Mail, Mic, MicOff,
  GitBranch, GitPullRequest, LayoutDashboard, LockKeyhole, LogOut,
  Menu, Search, Send, Settings, ShieldAlert, ShieldCheck, SlidersHorizontal, UserRound, X, XCircle,
} from 'lucide-react'
import './App.css'
import './live.css'
import './azure-resources.css'
import './account-dialog.css'
import './scan-controls.css'
import './sonarcloud.css'
import './code-quality.css'
import './governance.css'
import './agent-endpoint.css'

type Section = 'Overview' | 'Repositories' | 'Findings' | 'Pull requests' | 'Code Quality' | 'Governance'
type FindingSeverity = 'Critical' | 'High' | 'Medium' | 'Low'
type ReviewState = 'Needs review' | 'Approved' | 'Changes requested'
type LiveRepository = { id: number; name: string; fullName: string; owner: string; url: string; private: boolean; language: string; updatedAt: string; defaultBranch: string; archived: boolean; fork: boolean }
type LiveFinding = { kind: string; repo: string; repoUrl: string; number?: number; created_at?: string; updated_at?: string; rule?: { description?: string; security_severity_level?: string; severity?: string }; security_advisory?: { summary?: string; severity?: string }; secret_type?: string; secret_type_display_name?: string; most_recent_instance?: { location?: { path?: string } }; manifest_path?: string }
type LivePullRequest = { id: number; number: number; title: string; repo: string; htmlUrl: string; author: string; avatarUrl: string; branch: string; createdAt: string; draft: boolean }
type GitHubData = { repos: LiveRepository[]; findings: LiveFinding[]; pullRequests: LivePullRequest[]; scannedRepositoryCount: number; totalRepositoryCount: number; unavailable: string[]; syncedAt: string }
type CodeQualityRun = { id: number; repo: string; workflow: string; status: string; conclusion: string | null; branch: string; commit: string; url: string; updatedAt: string }
type CodeQualityAlert = { id: number; repo: string; tool: string; rule: string; severity: string; message: string; path: string; line: number | null; url: string; createdAt: string }
type CodeQualityData = { workflowRuns: CodeQualityRun[]; alerts: CodeQualityAlert[]; scannedRepositoryCount: number; totalRepositoryCount: number; unavailable: string[]; syncedAt: string }
type GovernanceControl = { id: string; domain: string; status: 'Evidence available' | 'Attention required' | 'Not assessed'; detail: string }
type GovernanceRecommendation = { priority: 'High' | 'Medium' | 'Informational'; title: string; detail: string }
type GovernanceSummary = { evidenceCount: number; attentionCount: number; notAssessedCount: number; openAlerts: number; pendingReviews: number; repositories: number; generatedAt: string }
type SonarCloudData = { organization: string; projectKey: string; projectName: string; projectUrl: string; qualityGate: string; conditions: { metric: string; status: string; comparator?: string; errorThreshold?: string; actualValue?: string }[]; measures: { bugs: number; vulnerabilities: number; codeSmells: number; coverage: number | null; duplicatedLinesDensity: number | null; linesOfCode: number; reliabilityRating: string | null; securityRating: string | null; maintainabilityRating: string | null }; analyzedAt: string | null; syncedAt: string }
type AzureLiveRepository = { id: string; name: string; fullName: string; owner: string; url: string; private: boolean; language: string; updatedAt: string; defaultBranch: string; archived: boolean; fork: boolean; provider: 'Azure DevOps'; project: string }
type AzureLivePullRequest = { id: number; number: number; title: string; repo: string; repositoryId: string; project: string; projectId: string; organization: string; htmlUrl: string; author: string; branch: string; createdAt: string; status: string; isDraft: boolean }
type AzureData = { organization: string; projects: { id: string; name: string; state: string }[]; repos: AzureLiveRepository[]; pullRequests: AzureLivePullRequest[]; totalRepositoryCount: number; scannedRepositoryCount: number; unavailable: string[]; syncedAt: string }
type AzureResource = { id: string; name: string; type: string; resourceGroup: string; location: string }
type AzureResourceInventory = { subscription: { id: string; name: string }; resources: AzureResource[]; resourceGroups: string[]; syncedAt: string }
const azureResourceTypeByServiceType: Record<string, string> = {
  'Virtual Machine': 'microsoft.compute/virtualmachines',
  'App Service': 'microsoft.web/sites',
  'Container Apps': 'microsoft.app/containerapps',
  AKS: 'microsoft.containerservice/managedclusters',
}
function azureDeploymentTarget(inventory: AzureResourceInventory) {
  const supportedResource = inventory.resources.find((resource) => Object.values(azureResourceTypeByServiceType).includes(resource.type.toLowerCase()))
  const serviceType = supportedResource && Object.entries(azureResourceTypeByServiceType).find(([, resourceType]) => resourceType === supportedResource.type.toLowerCase())?.[0]
  return {
    azureSubscription: inventory.subscription.id,
    resourceGroup: supportedResource?.resourceGroup || inventory.resourceGroups[0] || '',
    ...(supportedResource && serviceType ? { deploymentServiceType: serviceType, serviceName: supportedResource.name } : {}),
  }
}
type PullRequestRow = typeof initialPullRequests[number] & { url?: string; pullNumber?: number; provider?: 'GitHub' | 'Azure DevOps'; projectId?: string; repositoryId?: string }
type AppNotification = { id: string; title: string; detail: string; createdAt: string; read: boolean; level: 'success' | 'warning' }
type IdentityUser = { id: string; username: string; email: string; groups: string[]; role: 'reader' | 'admin' }
type AgentChatMessage = { id: number; role: 'assistant' | 'user'; text: string }
type SpeechRecognitionResultLike = ArrayLike<{ transcript: string }> & { isFinal: boolean }
type SpeechRecognitionEventLike = { resultIndex: number; results: ArrayLike<SpeechRecognitionResultLike> }
type SpeechRecognitionLike = {
  lang: string
  interimResults: boolean
  continuous: boolean
  onresult: ((event: SpeechRecognitionEventLike) => void) | null
  onerror: ((event: { error: string }) => void) | null
  onend: (() => void) | null
  start: () => void
  stop: () => void
}
type SpeechRecognitionConstructor = new () => SpeechRecognitionLike

function readNotifications(): AppNotification[] {
  try {
    const stored = JSON.parse(localStorage.getItem('devsecops.notifications') || '[]') as AppNotification[]
    return Array.isArray(stored) ? stored.slice(0, 20) : []
  } catch {
    return []
  }
}

const repositories = [
  { name: 'payments-api', org: 'acme-platform', provider: 'GitHub', language: 'TypeScript', findings: 8, quality: 'A', updated: '12 min ago', branch: 'main' },
  { name: 'customer-portal', org: 'acme-platform', provider: 'Azure', language: 'C#', findings: 3, quality: 'A', updated: '38 min ago', branch: 'main' },
  { name: 'infra-modules', org: 'cloud-foundation', provider: 'GitHub', language: 'Terraform', findings: 12, quality: 'B', updated: '1 hr ago', branch: 'main' },
  { name: 'identity-service', org: 'acme-platform', provider: 'Azure', language: 'C#', findings: 2, quality: 'A', updated: '2 hrs ago', branch: 'main' },
]

const initialFindings: { title: string; repo: string; severity: FindingSeverity; type: string; age: string; file: string }[] = [
  { title: 'Hardcoded credential detected', repo: 'payments-api', severity: 'Critical', type: 'Secret scanning', age: '12 min ago', file: 'src/config.ts' },
  { title: 'SQL query built from user input', repo: 'customer-portal', severity: 'High', type: 'Code scanning', age: '38 min ago', file: 'Controllers/Orders.cs' },
  { title: 'Container image runs as root', repo: 'infra-modules', severity: 'High', type: 'IaC scanning', age: '1 hr ago', file: 'modules/api/Dockerfile' },
  { title: 'Outdated cryptography package', repo: 'payments-api', severity: 'Medium', type: 'Dependency review', age: '2 hrs ago', file: 'package-lock.json' },
]

const initialPullRequests: { id: number; title: string; repo: string; author: string; initials: string; branch: string; checks: string; time: string; state: ReviewState }[] = [
  { id: 284, title: 'Rotate payment gateway credentials', repo: 'payments-api', author: 'Maya Chen', initials: 'MC', branch: 'security/rotate-gateway-keys', checks: '6 / 6 passed', time: '18 min ago', state: 'Needs review' },
  { id: 119, title: 'Add request validation to order endpoint', repo: 'customer-portal', author: 'Leo Martin', initials: 'LM', branch: 'fix/order-validation', checks: '5 / 5 passed', time: '42 min ago', state: 'Needs review' },
  { id: 67, title: 'Pin base image to supported release', repo: 'infra-modules', author: 'Ava Patel', initials: 'AP', branch: 'chore/pin-base-image', checks: '3 / 4 passed', time: '1 hr ago', state: 'Needs review' },
]

const navItems: { label: Section; icon: typeof LayoutDashboard }[] = [
  { label: 'Overview', icon: LayoutDashboard },
  { label: 'Repositories', icon: GitBranch },
  { label: 'Findings', icon: ShieldAlert },
  { label: 'Pull requests', icon: GitPullRequest },
  { label: 'Code Quality', icon: Code2 },
  { label: 'Governance', icon: ShieldCheck },
]

function relativeTime(value?: string) {
  if (!value) return 'Unknown'
  const minutes = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 60000))
  if (minutes < 1) return 'just now'
  if (minutes < 60) return `${minutes} min ago`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} hr${hours === 1 ? '' : 's'} ago`
  const days = Math.floor(hours / 24)
  return `${days} day${days === 1 ? '' : 's'} ago`
}

function formatLocalDate(value: Date) {
  return new Intl.DateTimeFormat(undefined, { weekday: 'long', month: 'long', day: 'numeric' }).format(value)
}

function formatLocalTime(value: Date) {
  return new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' }).format(value)
}

function getTimeOfDayGreeting(value: Date) {
  const hour = value.getHours()
  if (hour >= 5 && hour < 12) return 'Good morning'
  if (hour >= 12 && hour < 17) return 'Good afternoon'
  if (hour >= 17 && hour < 21) return 'Good evening'
  return 'Good night'
}

function normalizeSeverity(value: string): FindingSeverity {
  const severity = value.toLowerCase()
  if (severity === 'critical') return 'Critical'
  if (severity === 'high' || severity === 'error') return 'High'
  if (severity === 'medium' || severity === 'warning') return 'Medium'
  return 'Low'
}

function PasswordResetFlow({ onBack }: { onBack: () => void }) {
  const [email, setEmail] = useState('')
  const [pin, setPin] = useState('')
  const [password, setPassword] = useState('')
  const [sent, setSent] = useState(false)
  const [complete, setComplete] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  async function requestPin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const response = await fetch('/api/auth/password-reset/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      })
      const result = await response.json() as { message?: string; error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not send the reset PIN.')
      setSent(true)
      setMessage(result.message || 'If an account exists for that email, a PIN has been sent.')
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : 'Could not send the reset PIN.')
    } finally {
      setBusy(false)
    }
  }

  async function resetPassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const response = await fetch('/api/auth/password-reset/confirm', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, pin, password }),
      })
      const result = await response.json() as { message?: string; error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not reset the password.')
      setComplete(true)
      setMessage(result.message || 'Password reset complete.')
    } catch (resetError) {
      setError(resetError instanceof Error ? resetError.message : 'Could not reset the password.')
    } finally {
      setBusy(false)
    }
  }

  return <div className="auth-form-wrap reset-form-wrap">
    <div className="form-kicker">ACCOUNT RECOVERY</div>
    <h2>{complete ? 'Password updated' : sent ? 'Check your email' : 'Forgot password?'}</h2>
    <p className="form-description">{complete ? 'You can now sign in with your new password.' : sent ? 'Enter the 4-digit PIN and choose a new password.' : 'We’ll email a one-time 4-digit PIN to your account.'}</p>
    {complete ? <><p className="auth-success" role="status">{message}</p><button className="submit-button" type="button" onClick={onBack}>Back to sign in <ArrowRight size={16} /></button></> : sent ? <form onSubmit={resetPassword}>
      <label>Email address<input required type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} /></label>
      {message && <p className="reset-message" role="status">{message}</p>}
      <label>4-digit PIN<input required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{4}" maxLength={4} value={pin} onChange={(event) => setPin(event.target.value.replace(/\D/g, '').slice(0, 4))} placeholder="0000" /></label>
      <label>New password<input required type="password" autoComplete="new-password" minLength={8} maxLength={128} value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 8 characters" /></label>
      {error && <span className="pat-error" role="alert">{error}</span>}
      <button className="submit-button" type="submit" disabled={busy}>{busy ? 'Updating password…' : 'Reset password'} <KeyRound size={15} /></button>
      <button className="forgot-link reset-resend" type="button" onClick={() => { setSent(false); setPin(''); setPassword(''); setError('') }}>Request another PIN</button>
    </form> : <form onSubmit={requestPin}>
      <label>Email address<input required type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@company.com" /></label>
      {error && <span className="pat-error" role="alert">{error}</span>}
      <button className="submit-button" type="submit" disabled={busy}>{busy ? 'Sending PIN…' : 'Send 4-digit PIN'} <Mail size={15} /></button>
    </form>}
    {!complete && <button className="forgot-link reset-back" type="button" onClick={onBack}>Back to sign in</button>}
  </div>
}

function AuthScreen({ onAccountLogin }: { onAccountLogin: (name: string) => void }) {
  const [mode, setMode] = useState<'login' | 'signup'>('login')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [forgotOpen, setForgotOpen] = useState(false)
  const [accountError, setAccountError] = useState(() => {
    const params = new URLSearchParams(window.location.search)
    const entraError = params.get('entra_error')
    if (entraError) {
      params.delete('entra_error')
      const query = params.toString()
      window.history.replaceState({}, '', `${window.location.pathname}${query ? `?${query}` : ''}${window.location.hash}`)
    }
    return entraError || ''
  })
  const [accountBusy, setAccountBusy] = useState(false)

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void submitAccount()
  }

  async function submitAccount() {
    setAccountBusy(true)
    setAccountError('')
    try {
      const response = await fetch(`/api/auth/${mode === 'signup' ? 'signup' : 'login'}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(mode === 'signup' ? { username, email, password } : { identifier: username, password }),
      })
      const result = await response.json() as { user?: { username: string }; message?: string; error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not authenticate this account.')
      if (mode === 'signup') {
        if (!result.message) throw new Error('Could not create this account.')
        window.alert('Account is created successfully')
        setMode('login')
        setEmail('')
        setPassword('')
        return
      }
      if (!result.user) throw new Error('Could not authenticate this account.')
      onAccountLogin(result.user.username)
    } catch (error) {
      setAccountError(error instanceof Error ? error.message : 'Could not authenticate this account.')
    } finally {
      setAccountBusy(false)
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-art" aria-label="Security operations workspace">
        <div className="auth-brand"><span className="brand-mark"><ShieldCheck size={19} /></span><span className="brand-name">DevSecOps Copilot</span></div>
        <div className="auth-art-copy">
          <p className="eyebrow"><span className="status-dot" /> SECURITY OPERATIONS, IN FOCUS</p>
          <h1>Ship with<br /><em>confidence.</em></h1>
          <p className="auth-intro">One clear view of your code, cloud posture, and the changes moving through your pipeline.</p>
          <div className="mini-scan">
            <div className="mini-scan-top"><span><Activity size={15} /> LIVE POSTURE</span><span className="scan-live">MONITORING</span></div>
            <div className="scan-score"><strong>94</strong><span>/ 100<br />security score</span><div className="score-ring"><ShieldCheck size={21} /></div></div>
            <div className="scan-track"><i /></div>
            <div className="scan-bottom"><span>12 repositories monitored</span><span><ArrowUpRight size={13} /> +4 this month</span></div>
          </div>
        </div>
        <div className="auth-art-footer"><span>AZURE DEVOPS</span><i /><span>GITHUB</span><i /><span>CONTINUOUS ASSURANCE</span></div>
      </section>
      <section className="auth-panel">
        <div className="auth-panel-top"><span>{forgotOpen ? 'Need to sign in?' : mode === 'login' ? 'New to the workspace?' : 'Already registered?'}</span><button className="text-button" onClick={() => { if (forgotOpen) setForgotOpen(false); else setMode(mode === 'login' ? 'signup' : 'login'); setAccountError('') }}>{forgotOpen ? 'Sign in' : mode === 'login' ? 'Create account' : 'Sign in'} <ArrowRight size={15} /></button></div>
        {forgotOpen ? <PasswordResetFlow onBack={() => setForgotOpen(false)} /> : <div className="auth-form-wrap">
          <div className="form-kicker">{mode === 'login' ? 'WELCOME BACK' : 'GET STARTED'}</div>
          <h2>{mode === 'login' ? 'Sign in to your workspace' : 'Create your account'}</h2>
          <p className="form-description">{mode === 'login' ? 'Enter your username or email and password to continue.' : 'Choose a username, password, and recovery email.'}</p>
          <form onSubmit={submit}>
            <label>{mode === 'login' ? 'Username or email' : 'Username'}<input required type="text" autoComplete="username" minLength={mode === 'signup' ? 3 : undefined} maxLength={mode === 'signup' ? 32 : 254} value={username} onChange={(event) => setUsername(event.target.value)} /></label>
            {mode === 'signup' && <label>Recovery email<input required type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@company.com" /></label>}
            <label>Password<input required type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} minLength={8} maxLength={128} value={password} onChange={(event) => setPassword(event.target.value)} /></label>
            {accountError && <span className="pat-error" role="alert">{accountError}</span>}
            {mode === 'login' && <button className="forgot-link" type="button" onClick={() => { setForgotOpen(true); setAccountError('') }}>Forgot password?</button>}
            <button className="submit-button" type="submit" disabled={accountBusy}>{accountBusy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'} <ArrowRight size={17} /></button>
          </form>
          {mode === 'login' && <>
            <div className="auth-divider"><span />OR<span /></div>
            <button className="provider-button entra-button" type="button" onClick={() => { window.location.assign(import.meta.env.DEV ? '/api/auth/entra/start' : '/.auth/login/aad?post_login_redirect_uri=%2F') }}>
              <svg aria-hidden="true" viewBox="0 0 21 21"><rect x="1" y="1" width="9" height="9" fill="#f25022"/><rect x="11" y="1" width="9" height="9" fill="#7fba00"/><rect x="1" y="11" width="9" height="9" fill="#00a4ef"/><rect x="11" y="11" width="9" height="9" fill="#ffb900"/></svg>
              Sign in with Microsoft
            </button>
          </>}
          <p className="auth-notice"><LockKeyhole size={13} /> Sign in with an account you have registered.</p>
        </div>}
        <div className="auth-legal">By continuing, you agree to our <button>Terms</button> and <button>Privacy Policy</button>.</div>
      </section>
    </main>
  )
}

const agentEndpoint = 'https://copilotstudio.preview.microsoft.com/environments/21b3e4d4-ecd6-ee94-9c57-01e57edbb010/agents/e0904bdb-8c90-4378-93f0-c5083e97e110?shareRef=8af792c4fd5647c3bfa7005410c1i75p'

function AgentChatPanel({ initialPrompt = '' }: { initialPrompt?: string }) {
  const [draft, setDraft] = useState(initialPrompt)
  const [messages, setMessages] = useState<AgentChatMessage[]>([{ id: 1, role: 'assistant', text: 'Hi! Describe the deployment workflow you want to create. You can type or use the microphone to dictate your prompt.' }])
  const [isListening, setIsListening] = useState(false)
  const [voiceError, setVoiceError] = useState('')
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null)
  const messagesEndRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  }, [messages])

  useEffect(() => () => recognitionRef.current?.stop(), [])

  function toggleVoiceInput() {
    if (isListening) {
      recognitionRef.current?.stop()
      setIsListening(false)
      return
    }

    const speechWindow = window as Window & { SpeechRecognition?: SpeechRecognitionConstructor; webkitSpeechRecognition?: SpeechRecognitionConstructor }
    const SpeechRecognition = speechWindow.SpeechRecognition || speechWindow.webkitSpeechRecognition
    if (!SpeechRecognition) {
      setVoiceError('Speech input is not supported in this browser. You can type your prompt instead.')
      return
    }

    setVoiceError('')
    const recognition = new SpeechRecognition()
    recognition.lang = navigator.language || 'en-US'
    recognition.continuous = false
    recognition.interimResults = false
    recognition.onresult = (event) => {
      const transcript = Array.from({ length: event.results.length - event.resultIndex }, (_, index) => event.results[event.resultIndex + index])
        .filter((result) => result.isFinal)
        .map((result) => result[0].transcript.trim())
        .filter(Boolean)
        .join(' ')
      if (transcript) setDraft((current) => `${current}${current && !current.endsWith(' ') ? ' ' : ''}${transcript}`)
    }
    recognition.onerror = (event) => {
      setIsListening(false)
      setVoiceError(event.error === 'not-allowed' ? 'Microphone access was denied. Allow microphone access in your browser settings.' : 'Speech input could not start. Try again or type your prompt.')
    }
    recognition.onend = () => setIsListening(false)
    recognitionRef.current = recognition
    try {
      recognition.start()
      setIsListening(true)
    } catch {
      setIsListening(false)
      setVoiceError('Speech input could not start. Try again or type your prompt.')
    }
  }

  function submitPrompt(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const prompt = draft.trim()
    if (!prompt) return
    setMessages((current) => [...current, { id: Date.now(), role: 'user', text: prompt }])
    setDraft('')
  }

  return <div className="agent-chat-panel">
    <div className="agent-chat-toolbar">
      <div className="agent-chat-identity"><span><Bot size={17} /></span><div><strong>Decop</strong><small>Text and voice prompts</small></div></div>
      <a className="agent-open-link" href={agentEndpoint} target="_blank" rel="noopener noreferrer" title="Open the configured Copilot Studio agent">Open agent <ArrowUpRight size={14} /></a>
    </div>
    <div className="agent-chat-status"><span className="agent-chat-status-dot" /> Prompt capture is ready <span>·</span> Agent replies require a connected chat endpoint</div>
    <div className="agent-chat-messages" role="log" aria-live="polite" aria-label="Deployment agent conversation">
      {messages.map((message) => <div className={`agent-chat-message ${message.role}`} key={message.id}>
        {message.role === 'assistant' && <span className="agent-message-avatar"><Bot size={15} /></span>}
        <p>{message.text}</p>
      </div>)}
      <div ref={messagesEndRef} />
    </div>
    <form className="agent-chat-composer" onSubmit={submitPrompt}>
      <textarea aria-label="Message Decop" placeholder="Describe your deployment prompt…" rows={2} value={draft} onChange={(event) => setDraft(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) { event.preventDefault(); event.currentTarget.form?.requestSubmit() } }} />
      <div className="agent-chat-actions">
        <span className="agent-voice-feedback" role="status">{voiceError || (isListening ? 'Listening… speak now' : 'Enter a prompt or dictate with the microphone')}</span>
        <div>
          <button className={`agent-mic-button ${isListening ? 'listening' : ''}`} type="button" aria-label={isListening ? 'Stop voice input' : 'Start voice input'} title={isListening ? 'Stop voice input' : 'Start voice input'} onClick={toggleVoiceInput}>{isListening ? <MicOff size={17} /> : <Mic size={17} />}</button>
          <button className="agent-send-button" type="submit" aria-label="Send prompt" title="Send prompt" disabled={!draft.trim()}><Send size={16} /></button>
        </div>
      </div>
    </form>
  </div>
}

function AgentChatDialog({ onClose, initialPrompt }: { onClose: () => void; initialPrompt?: string }) {
  return <div className="agent-chat-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}>
    <section className="agent-chat-dialog" role="dialog" aria-modal="true" aria-labelledby="agent-chat-title">
      <header className="agent-chat-dialog-header">
        <div><span className="panel-kicker">AI ASSISTANCE</span><h2 id="agent-chat-title">Decop</h2></div>
        <button className="icon-button" type="button" aria-label="Close Decop" onClick={onClose}><X size={18} /></button>
      </header>
      <AgentChatPanel initialPrompt={initialPrompt} />
    </section>
  </div>
}

function GovernancePage({ controls, recommendations, summary, loading, demoMode, onDownload, onAskAgent }: {
  controls: GovernanceControl[]
  recommendations: GovernanceRecommendation[]
  summary: GovernanceSummary
  loading: boolean
  demoMode: boolean
  onDownload: () => void
  onAskAgent: () => void
}) {
  return <section className="panel full-panel governance-panel">
    <div className="governance-heading"><div><div className="panel-kicker">GOVERNANCE &amp; COMPLIANCE</div><h2>Evidence report</h2><p>{demoMode ? 'DEMO DATA: connect live providers to replace seeded examples with actual control evidence.' : 'Operational control evidence from connected providers. This is not a certification or formal audit opinion.'}</p></div><div className="governance-actions"><button className="outline-button small-outline" onClick={onDownload}><Download size={14} /> Download report</button><button className="submit-button" onClick={onAskAgent}><Bot size={15} /> Ask Decop</button></div></div>
    <div className="governance-report-meta"><span>Generated {summary.generatedAt}</span><span>{demoMode ? 'DEMO DATA' : 'LIVE PROVIDER DATA'}</span><span>Framework mapping: not configured</span><span>{loading ? 'Refreshing evidence…' : 'Evidence is based on the latest loaded provider data'}</span></div>
    <div className="governance-summary" aria-label="Governance report summary">
      <div><span>Evidence available</span><strong>{summary.evidenceCount}</strong></div>
      <div><span>Attention required</span><strong>{summary.attentionCount}</strong></div>
      <div><span>Not assessed</span><strong>{summary.notAssessedCount}</strong></div>
      <div><span>Open code alerts</span><strong>{summary.openAlerts}</strong></div>
      <div><span>Pending reviews</span><strong>{summary.pendingReviews}</strong></div>
    </div>
    <div className="governance-section"><div className="governance-section-heading"><h3>Control evidence</h3><span>{summary.repositories} repositories in current scope</span></div>
      <div className="governance-controls">{controls.map((control) => <article className="governance-control" key={control.id}><div><strong>{control.domain}</strong><p>{control.detail}</p></div><span className={`governance-status ${control.status === 'Evidence available' ? 'evidence' : control.status === 'Attention required' ? 'attention' : 'unassessed'}`}>{control.status}</span></article>)}</div>
    </div>
    <div className="governance-section"><div className="governance-section-heading"><h3>Recommendations</h3><span>{recommendations.length} suggested actions</span></div>
      <div className="governance-recommendations">{recommendations.map((recommendation, index) => <article className="governance-recommendation" key={`${recommendation.title}-${index}`}><span className={`governance-priority ${recommendation.priority.toLowerCase()}`}>{recommendation.priority}</span><div><strong>{recommendation.title}</strong><p>{recommendation.detail}</p></div></article>)}</div>
    </div>
  </section>
}

function App() {
  const [user, setUser] = useState<string | null>(null)
  const [serverAuthenticated, setServerAuthenticated] = useState(false)
  const [githubConnected, setGithubConnected] = useState(false)
  const [azureConnected, setAzureConnected] = useState(false)
  const [azureOrganization, setAzureOrganization] = useState('')
  const [authLoading, setAuthLoading] = useState(true)
  const [liveData, setLiveData] = useState<GitHubData | null>(null)
  const [codeQualityData, setCodeQualityData] = useState<CodeQualityData | null>(null)
  const [codeQualityLoading, setCodeQualityLoading] = useState(false)
  const [codeQualityError, setCodeQualityError] = useState('')
  const [sonarCloudConnected, setSonarCloudConnected] = useState(false)
  const [sonarCloudData, setSonarCloudData] = useState<SonarCloudData | null>(null)
  const [sonarCloudLoading, setSonarCloudLoading] = useState(false)
  const [sonarCloudError, setSonarCloudError] = useState('')
  const [azureData, setAzureData] = useState<AzureData | null>(null)
  const [azureResourceManagerConnected, setAzureResourceManagerConnected] = useState(false)
  const [azureSubscriptionName, setAzureSubscriptionName] = useState('')
  const [azureResourceInventory, setAzureResourceInventory] = useState<AzureResourceInventory | null>(null)
  const [azureResourceLoading, setAzureResourceLoading] = useState(false)
  const [azureResourceError, setAzureResourceError] = useState('')
  const [liveDataLoading, setLiveDataLoading] = useState(false)
  const [azureDataLoading, setAzureDataLoading] = useState(false)
  const liveScanController = useRef<AbortController | null>(null)
  const azureScanController = useRef<AbortController | null>(null)
  const [liveDataError, setLiveDataError] = useState('')
  const [azureDataError, setAzureDataError] = useState('')
  const [section, setSection] = useState<Section>('Overview')
  const [pullRequests, setPullRequests] = useState(initialPullRequests)
  const [githubReviewStates, setGithubReviewStates] = useState<Record<number, ReviewState>>({})
  const [azureReviewStates, setAzureReviewStates] = useState<Record<string, ReviewState>>({})
  const [query, setQuery] = useState('')
  const [severityFilter, setSeverityFilter] = useState('All severity')
  const [notice, setNotice] = useState('')
  const [notifications, setNotifications] = useState<AppNotification[]>(readNotifications)
  const [notificationsOpen, setNotificationsOpen] = useState(false)
  const [iamUsers, setIamUsers] = useState<IdentityUser[]>([])
  const [iamLoading, setIamLoading] = useState(false)
  const [iamError, setIamError] = useState('')
  const [iamDrafts, setIamDrafts] = useState<Record<string, { username: string; role: 'reader' | 'admin' }>>({})
  const [iamSaving, setIamSaving] = useState<Record<string, boolean>>({})
  const [agentProvider, setAgentProvider] = useState<'GitHub Actions' | 'Azure DevOps'>('GitHub Actions')
  const [agentConfig, setAgentConfig] = useState({
    projectName: 'payments-api',
    environment: 'All environments',
    imageName: 'acme/payments-api',
    buildCommand: 'npm install && npm run build',
    deployCommand: 'npm run start',
    azureSubscription: 'Production subscription',
    resourceGroup: 'rg-platform-prod',
    deploymentServiceType: 'App Service',
    serviceName: 'payments-api-prod',
  })
  const [azureCredentials, setAzureCredentials] = useState({ tenantId: '', clientId: '', subscriptionId: '', clientSecret: '' })
  const [azureResourceConnecting, setAzureResourceConnecting] = useState(false)
  const [generatedPipeline, setGeneratedPipeline] = useState('')
  const [agentInitialPrompt, setAgentInitialPrompt] = useState('')
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [accountMenuOpen, setAccountMenuOpen] = useState(false)
  const [accountPanel, setAccountPanel] = useState<'Profile' | 'Settings' | 'IAM' | 'AI Agent' | null>(null)
  const [githubDialogOpen, setGithubDialogOpen] = useState(false)
  const [dashboardGithubToken, setDashboardGithubToken] = useState('')
  const [dashboardGithubError, setDashboardGithubError] = useState('')
  const [dashboardGithubConnecting, setDashboardGithubConnecting] = useState(false)
  const [azureDialogOpen, setAzureDialogOpen] = useState(false)
  const [dashboardAzureOrganization, setDashboardAzureOrganization] = useState('')
  const [dashboardAzureToken, setDashboardAzureToken] = useState('')
  const [dashboardAzureError, setDashboardAzureError] = useState('')
  const [dashboardAzureConnecting, setDashboardAzureConnecting] = useState(false)
  const [sonarCloudDialogOpen, setSonarCloudDialogOpen] = useState(false)
  const [sonarCloudOrganizationInput, setSonarCloudOrganizationInput] = useState('')
  const [sonarCloudProjectKeyInput, setSonarCloudProjectKeyInput] = useState('')
  const [sonarCloudTokenInput, setSonarCloudTokenInput] = useState('')
  const [sonarCloudConnectError, setSonarCloudConnectError] = useState('')
  const [sonarCloudConnecting, setSonarCloudConnecting] = useState(false)
  const [autoSync, setAutoSync] = useState(() => localStorage.getItem('devsecops.autoSync') === 'true')
  const [compactRows, setCompactRows] = useState(() => localStorage.getItem('devsecops.compactRows') === 'true')
  const [clockNow, setClockNow] = useState(() => new Date())

  useEffect(() => {
    fetch('/api/session')
      .then(async (response) => {
        if (!response.ok) throw new Error('Unable to restore GitHub session')
        return response.json() as Promise<{ user: { name?: string; username?: string; login?: string } | null; githubConnected?: boolean; azureConnected?: boolean; azureOrganization?: string | null; sonarCloudConnected?: boolean; sonarCloudOrganization?: string | null; sonarCloudProjectKey?: string | null; azureResourceManagerConnected?: boolean; azureSubscriptionName?: string | null }>
      })
      .then((session) => {
        if (session.user) {
          setUser(session.user.name || session.user.username || session.user.login || 'User')
          setServerAuthenticated(true)
          setGithubConnected(Boolean(session.githubConnected))
          setAzureConnected(Boolean(session.azureConnected))
          setAzureOrganization(session.azureOrganization || '')
          setAzureResourceManagerConnected(Boolean(session.azureResourceManagerConnected))
          setAzureSubscriptionName(session.azureSubscriptionName || '')
          setSonarCloudConnected(Boolean(session.sonarCloudConnected))
          setSonarCloudOrganizationInput(session.sonarCloudOrganization || '')
          setSonarCloudProjectKeyInput(session.sonarCloudProjectKey || '')
          if (session.githubConnected) setLiveDataLoading(true)
          if (session.azureConnected) setAzureDataLoading(true)
        }
      })
      .catch(() => undefined)
      .finally(() => setAuthLoading(false))
  }, [])

  function addNotification(title: string, detail: string, level: AppNotification['level'] = 'success') {
    const notification: AppNotification = { id: crypto.randomUUID(), title, detail, createdAt: new Date().toISOString(), read: false, level }
    setNotifications((current) => {
      const updated = [notification, ...current].slice(0, 20)
      localStorage.setItem('devsecops.notifications', JSON.stringify(updated))
      return updated
    })
  }

  async function refreshLiveData(notify = true) {
    if (liveScanController.current) return
    const controller = new AbortController()
    liveScanController.current = controller
    setLiveDataLoading(true)
    setLiveDataError('')
    try {
      const response = await fetch('/api/github/data', { signal: controller.signal })
      const result = await response.json() as GitHubData & { error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not load GitHub data.')
      setLiveData(result)
      if (notify) addNotification('GitHub scan completed', `${result.totalRepositoryCount} repositories and ${result.pullRequests.length} open pull requests loaded.`)
    } catch (error) {
      if (controller.signal.aborted) return
      const message = error instanceof Error ? error.message : 'Could not load GitHub data.'
      setLiveDataError(message)
      if (notify) addNotification('GitHub scan failed', message, 'warning')
    } finally {
      if (liveScanController.current === controller) {
        liveScanController.current = null
        setLiveDataLoading(false)
      }
    }
  }

  async function refreshAzureData(notify = true) {
    if (azureScanController.current) return
    const controller = new AbortController()
    azureScanController.current = controller
    setAzureDataLoading(true)
    setAzureDataError('')
    try {
      const response = await fetch('/api/azure/data', { signal: controller.signal })
      const result = await response.json() as AzureData & { error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not load Azure DevOps data.')
      setAzureData(result)
      if (notify) addNotification('Azure DevOps scan completed', `${result.totalRepositoryCount} repositories and ${result.pullRequests.length} active pull requests loaded from ${result.organization}.`)
    } catch (error) {
      if (controller.signal.aborted) return
      const message = error instanceof Error ? error.message : 'Could not load Azure DevOps data.'
      setAzureDataError(message)
      if (notify) addNotification('Azure DevOps scan failed', message, 'warning')
    } finally {
      if (azureScanController.current === controller) {
        azureScanController.current = null
        setAzureDataLoading(false)
      }
    }
  }

  async function refreshCodeQuality() {
    if (!githubConnected || codeQualityLoading) return
    setCodeQualityLoading(true)
    setCodeQualityError('')
    try {
      const response = await fetch('/api/github/code-quality')
      const result = await response.json() as CodeQualityData & { error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not load code quality results.')
      setCodeQualityData(result)
    } catch (error) {
      setCodeQualityError(error instanceof Error ? error.message : 'Could not load code quality results.')
    } finally {
      setCodeQualityLoading(false)
    }
  }

  async function refreshSonarCloudData(notify = true) {
    setSonarCloudLoading(true)
    setSonarCloudError('')
    try {
      const response = await fetch('/api/sonarcloud/data')
      const result = await response.json() as SonarCloudData & { error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not load SonarCloud results.')
      setSonarCloudData(result)
      if (notify) addNotification('SonarCloud scan results refreshed', `${result.qualityGate} quality gate · ${result.measures.bugs} bugs · ${result.measures.vulnerabilities} vulnerabilities.`)
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Could not load SonarCloud results.'
      setSonarCloudError(message)
      if (notify) addNotification('SonarCloud refresh failed', message, 'warning')
    } finally {
      setSonarCloudLoading(false)
    }
  }

  async function connectSonarCloud(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSonarCloudConnecting(true)
    setSonarCloudConnectError('')
    const token = sonarCloudTokenInput
    setSonarCloudTokenInput('')
    try {
      const response = await fetch('/api/sonarcloud/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ organization: sonarCloudOrganizationInput, projectKey: sonarCloudProjectKeyInput, token }),
      })
      const result = await response.json() as SonarCloudData & { error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not connect SonarCloud.')
      setSonarCloudData(result)
      setSonarCloudConnected(true)
      setSonarCloudProjectKeyInput(result.projectKey)
      setSonarCloudDialogOpen(false)
      addNotification('SonarCloud connected', `${result.projectName} · ${result.qualityGate} quality gate.`)
    } catch (error) {
      setSonarCloudConnectError(error instanceof Error ? error.message : 'Could not connect SonarCloud.')
    } finally {
      setSonarCloudConnecting(false)
    }
  }

  async function disconnectSonarCloud() {
    const response = await fetch('/api/sonarcloud/disconnect', { method: 'POST' })
    const result = await response.json() as { error?: string }
    if (!response.ok) throw new Error(result.error || 'Could not disconnect SonarCloud.')
    setSonarCloudConnected(false)
    setSonarCloudData(null)
    setSonarCloudError('')
    setSonarCloudOrganizationInput('')
    setSonarCloudProjectKeyInput('')
  }

  function cancelScans() {
    liveScanController.current?.abort()
    azureScanController.current?.abort()
  }

  async function refreshAzureResourceInventory(notify = true) {
    setAzureResourceLoading(true)
    setAzureResourceError('')
    try {
      const response = await fetch('/api/azure-resources/data')
      const result = await response.json() as AzureResourceInventory & { error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not load Azure subscription resources.')
      setAzureResourceInventory(result)
      setAzureSubscriptionName(result.subscription.name)
      setAgentConfig((current) => ({ ...current, ...azureDeploymentTarget(result) }))
      if (notify) addNotification('Azure resources refreshed', `${result.resources.length} resources loaded from ${result.subscription.name}.`)
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Could not load Azure subscription resources.'
      setAzureResourceError(message)
      if (notify) addNotification('Azure resource refresh failed', message, 'warning')
    } finally {
      setAzureResourceLoading(false)
    }
  }

  async function connectAzureSubscription(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAzureResourceConnecting(true)
    setAzureResourceError('')
    try {
      const response = await fetch('/api/azure-resources/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(azureCredentials),
      })
      const result = await response.json() as AzureResourceInventory & { error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not connect the Azure subscription.')
      setAzureResourceInventory(result)
      setAzureSubscriptionName(result.subscription.name)
      setAgentConfig((current) => ({ ...current, ...azureDeploymentTarget(result) }))
      setAzureResourceManagerConnected(true)
      setAzureCredentials((current) => ({ ...current, clientSecret: '' }))
      addNotification('Azure subscription connected', `${result.resources.length} live resources loaded from ${result.subscription.name}.`)
    } catch (error) {
      setAzureResourceError(error instanceof Error ? error.message : 'Could not connect the Azure subscription.')
    } finally {
      setAzureResourceConnecting(false)
    }
  }

  async function disconnectAzureSubscription() {
    const response = await fetch('/api/azure-resources/disconnect', { method: 'POST' })
    const result = await response.json() as { error?: string }
    if (!response.ok) throw new Error(result.error || 'Could not disconnect the Azure subscription.')
    setAzureResourceManagerConnected(false)
    setAzureSubscriptionName('')
    setAzureResourceInventory(null)
    setAzureResourceError('')
    setAgentConfig((current) => ({ ...current, azureSubscription: 'Production subscription', resourceGroup: 'rg-platform-prod', deploymentServiceType: 'App Service', serviceName: 'payments-api-prod' }))
    addNotification('Azure subscription disconnected', 'The saved service-principal credential was removed.')
  }

  useEffect(() => {
    if (!githubConnected) return
    let active = true
    const controller = new AbortController()
    liveScanController.current = controller
    async function loadData() {
      try {
        const response = await fetch('/api/github/data', { signal: controller.signal })
        const result = await response.json() as GitHubData & { error?: string }
        if (!response.ok) throw new Error(result.error || 'Could not load GitHub data.')
        if (active) setLiveData(result)
      } catch (error) {
        if (active && !controller.signal.aborted) setLiveDataError(error instanceof Error ? error.message : 'Could not load GitHub data.')
      } finally {
        if (active && liveScanController.current === controller) {
          liveScanController.current = null
          setLiveDataLoading(false)
        }
      }
    }
    void loadData()
    return () => {
      active = false
      controller.abort()
      if (liveScanController.current === controller) liveScanController.current = null
    }
  }, [githubConnected])

  useEffect(() => {
    if (!azureConnected) return
    let active = true
    const controller = new AbortController()
    azureScanController.current = controller
    async function loadAzureData() {
      try {
        const response = await fetch('/api/azure/data', { signal: controller.signal })
        const result = await response.json() as AzureData & { error?: string }
        if (!response.ok) throw new Error(result.error || 'Could not load Azure DevOps data.')
        if (active) setAzureData(result)
      } catch (error) {
        if (active && !controller.signal.aborted) setAzureDataError(error instanceof Error ? error.message : 'Could not load Azure DevOps data.')
      } finally {
        if (active && azureScanController.current === controller) {
          azureScanController.current = null
          setAzureDataLoading(false)
        }
      }
    }
    void loadAzureData()
    return () => {
      active = false
      controller.abort()
      if (azureScanController.current === controller) azureScanController.current = null
    }
  }, [azureConnected])

  useEffect(() => {
    if (!sonarCloudConnected) return
    let active = true
    fetch('/api/sonarcloud/data')
      .then(async (response) => {
        const result = await response.json() as SonarCloudData & { error?: string }
        if (!response.ok) throw new Error(result.error || 'Could not load SonarCloud results.')
        if (active) setSonarCloudData(result)
      })
      .catch((error) => {
        if (active) setSonarCloudError(error instanceof Error ? error.message : 'Could not load SonarCloud results.')
      })
    return () => { active = false }
  }, [sonarCloudConnected])

  useEffect(() => {
    if (!azureResourceManagerConnected) return
    let active = true
    fetch('/api/azure-resources/data')
      .then(async (response) => {
        const result = await response.json() as AzureResourceInventory & { error?: string }
        if (!response.ok) throw new Error(result.error || 'Could not load Azure subscription resources.')
        if (active) {
          setAzureResourceInventory(result)
          setAzureSubscriptionName(result.subscription.name)
          setAgentConfig((current) => ({ ...current, ...azureDeploymentTarget(result) }))
        }
      })
      .catch((error) => {
        if (active) setAzureResourceError(error instanceof Error ? error.message : 'Could not load Azure subscription resources.')
      })
      .finally(() => { if (active) setAzureResourceLoading(false) })
    return () => { active = false }
  }, [azureResourceManagerConnected])

  useEffect(() => {
    if ((!githubConnected && !azureConnected && !azureResourceManagerConnected && !sonarCloudConnected) || !autoSync) return
    const timer = window.setInterval(async () => {
      if (githubConnected) void refreshLiveData(false)
      if (azureConnected) void refreshAzureData(false)
      if (azureResourceManagerConnected) void refreshAzureResourceInventory(false)
      if (sonarCloudConnected) void refreshSonarCloudData(false)
    }, 5 * 60 * 1000)
    return () => window.clearInterval(timer)
  }, [autoSync, azureConnected, azureResourceManagerConnected, githubConnected, sonarCloudConnected])

  useEffect(() => {
    if (!accountMenuOpen && !accountPanel && !notificationsOpen) return
    function closeOnEscape(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setAccountMenuOpen(false)
        setAccountPanel(null)
        setNotificationsOpen(false)
      }
    }
    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [accountMenuOpen, accountPanel, notificationsOpen])

  useEffect(() => {
    if (accountPanel !== 'IAM') return
    void loadIamUsers()
  }, [accountPanel])

  useEffect(() => {
    const timer = window.setInterval(() => setClockNow(new Date()), 30_000)
    return () => window.clearInterval(timer)
  }, [])

  if (authLoading) return <main className="auth-loading" aria-label="Checking connection"><span className="brand-mark"><ShieldCheck size={19} /></span></main>
  if (!user) return <AuthScreen onAccountLogin={(name) => { setUser(name); setServerAuthenticated(true); setGithubConnected(false); setAzureConnected(false) }} />

  const hasLiveProviders = githubConnected || azureConnected
  const dashboardRepositories = [
    ...(githubConnected ? (liveData?.repos || []).map((repo) => ({ name: repo.name, org: repo.owner, provider: 'GitHub', language: repo.language, findings: liveData?.findings.filter((finding) => finding.repo === repo.fullName).length || 0, quality: '—', updated: relativeTime(repo.updatedAt), branch: repo.defaultBranch })) : []),
    ...(azureConnected ? (azureData?.repos || []).map((repo) => ({ name: repo.name, org: repo.owner, provider: 'Azure DevOps', language: repo.language, findings: 0, quality: '—', updated: relativeTime(repo.updatedAt), branch: repo.defaultBranch })) : []),
    ...(!hasLiveProviders ? repositories : []),
  ]
  const dashboardFindings = githubConnected
    ? (liveData?.findings || []).map((finding) => ({ title: finding.rule?.description || finding.security_advisory?.summary || finding.secret_type_display_name || finding.secret_type || `${finding.kind} alert`, repo: finding.repo.split('/').at(-1) || finding.repo, severity: normalizeSeverity(finding.rule?.security_severity_level || finding.security_advisory?.severity || (finding.kind === 'Secret scanning' ? 'high' : 'low')), type: finding.kind, age: relativeTime(finding.updated_at || finding.created_at), file: finding.most_recent_instance?.location?.path || finding.manifest_path || 'View alert on GitHub' }))
    : azureConnected ? [] : initialFindings
  const dashboardPullRequests: PullRequestRow[] = [
    ...(githubConnected ? (liveData?.pullRequests || []).map((pullRequest) => ({ id: pullRequest.id, pullNumber: pullRequest.number, title: pullRequest.title, repo: pullRequest.repo, author: pullRequest.author, initials: pullRequest.author.slice(0, 2).toUpperCase(), branch: pullRequest.branch, checks: 'Status not loaded', time: relativeTime(pullRequest.createdAt), state: githubReviewStates[pullRequest.id] || 'Needs review' as ReviewState, url: pullRequest.htmlUrl, provider: 'GitHub' as const })) : []),
    ...(azureConnected ? (azureData?.pullRequests || []).map((pullRequest) => ({ id: pullRequest.id, pullNumber: pullRequest.number, title: pullRequest.title, repo: `${pullRequest.project}/${pullRequest.repo}`, author: pullRequest.author, initials: pullRequest.author.slice(0, 2).toUpperCase(), branch: pullRequest.branch, checks: 'Status not loaded', time: relativeTime(pullRequest.createdAt), state: azureReviewStates[`${pullRequest.repositoryId}:${pullRequest.id}`] || 'Needs review' as ReviewState, url: pullRequest.htmlUrl, provider: 'Azure DevOps' as const, projectId: pullRequest.projectId, repositoryId: pullRequest.repositoryId })) : []),
    ...(!hasLiveProviders ? pullRequests : []),
  ]
  const azureDeploymentSubscriptions = azureResourceManagerConnected && azureResourceInventory
    ? [{ id: azureResourceInventory.subscription.id, name: azureResourceInventory.subscription.name }]
    : [{ id: 'Production subscription', name: 'Production subscription (demo)' }, { id: 'Development subscription', name: 'Development subscription (demo)' }, { id: 'Shared services', name: 'Shared services (demo)' }]
  const azureDeploymentResourceGroups = azureResourceManagerConnected
    ? azureResourceInventory?.resourceGroups || []
    : ['rg-platform-prod', 'rg-web-prod', 'rg-data-prod', 'rg-shared-services']
  const azureServiceNamesByType: Record<string, string[]> = Object.fromEntries(Object.entries(azureResourceTypeByServiceType).map(([serviceType, resourceType]) => [
    serviceType,
    azureResourceManagerConnected
      ? (azureResourceInventory?.resources || []).filter((resource) => resource.type.toLowerCase() === resourceType).map((resource) => resource.name)
      : serviceType === 'Virtual Machine' ? ['vm-web-prod-01', 'vm-api-prod-02']
        : serviceType === 'App Service' ? ['payments-api-prod', 'portal-web-prod']
          : serviceType === 'Container Apps' ? ['orders-worker-prod', 'gateway-prod']
            : ['aks-platform-prod', 'aks-payments-prod'],
  ]))
  const pendingReviews = dashboardPullRequests.filter((pullRequest) => pullRequest.state === 'Needs review').length
  const repoCount = hasLiveProviders ? dashboardRepositories.length : 12
  const findingCount = githubConnected ? liveData?.findings.length || 0 : azureConnected ? 0 : 25
  const severityCounts = dashboardFindings.reduce<Record<FindingSeverity, number>>((counts, finding) => ({ ...counts, [finding.severity]: counts[finding.severity] + 1 }), { Critical: 0, High: 0, Medium: 0, Low: 0 })
  const criticalCodeAlerts = (codeQualityData?.alerts || []).filter((alert) => ['critical', 'high'].includes(alert.severity.toLowerCase())).length
  const successfulCodeRuns = (codeQualityData?.workflowRuns || []).filter((run) => run.conclusion === 'success').length
  const failedCodeRuns = (codeQualityData?.workflowRuns || []).filter((run) => run.status === 'completed' && run.conclusion !== 'success').length
  const hasLoadedChangeData = Boolean((githubConnected && liveData) || (azureConnected && azureData))
  const governanceControls: GovernanceControl[] = [
    { id: 'identity', domain: 'Identity and access inventory', status: iamUsers.length ? 'Evidence available' : 'Not assessed', detail: iamUsers.length ? `${iamUsers.length} user profiles loaded with group and role assignments.` : 'IAM profile evidence has not been loaded for this report.' },
    { id: 'source', domain: 'Source repository governance', status: githubConnected || azureConnected ? 'Evidence available' : 'Attention required', detail: `${githubConnected ? 'GitHub connected' : 'GitHub not connected'}; ${azureConnected ? 'Azure DevOps connected' : 'Azure DevOps not connected'}. Current scope: ${dashboardRepositories.length} repositories.` },
    { id: 'scanning', domain: 'Automated code scanning', status: !githubConnected || !codeQualityData ? 'Not assessed' : criticalCodeAlerts || failedCodeRuns || !codeQualityData.workflowRuns.length ? 'Attention required' : 'Evidence available', detail: !codeQualityData ? 'CodeQL workflow and alert evidence is not loaded.' : `${codeQualityData.workflowRuns.length} workflow runs, ${codeQualityData.alerts.length} open alerts, ${successfulCodeRuns} successful runs${failedCodeRuns ? `, ${failedCodeRuns} failed runs` : ''}.` },
    { id: 'change', domain: 'Change and pull-request review', status: !hasLoadedChangeData ? 'Not assessed' : pendingReviews ? 'Attention required' : 'Evidence available', detail: !hasLoadedChangeData ? 'Pull-request evidence is not available until a source is connected and synced.' : `${pendingReviews} pull requests currently need review out of ${dashboardPullRequests.length} loaded.` },
    { id: 'cloud', domain: 'Cloud resource inventory', status: azureResourceManagerConnected && azureResourceInventory ? 'Evidence available' : 'Not assessed', detail: azureResourceManagerConnected && azureResourceInventory ? `${azureResourceInventory.resources.length} resources across ${azureResourceInventory.resourceGroups.length} resource groups in ${azureResourceInventory.subscription.name}.` : 'Azure Resource Manager inventory is not connected; deployment resources are not assessed.' },
    { id: 'framework', domain: 'Compliance framework mapping', status: 'Not assessed', detail: 'No framework or control mapping is configured. This report is operational evidence, not a certification.' },
  ]
  const governanceRecommendations: GovernanceRecommendation[] = []
  if (!githubConnected) governanceRecommendations.push({ priority: 'Medium', title: 'Connect GitHub evidence', detail: 'Connect GitHub with repository, Actions read, and code-scanning alert read permissions to assess CodeQL coverage and findings.' })
  else if (!codeQualityData || !codeQualityData.workflowRuns.length) governanceRecommendations.push({ priority: 'High', title: 'Verify the CodeQL workflow', detail: 'Ensure the CodeQL or CodeQIL workflow is enabled on the default branch and has completed at least once.' })
  if (criticalCodeAlerts) governanceRecommendations.push({ priority: 'High', title: 'Prioritize high-severity code alerts', detail: `${criticalCodeAlerts} open CodeQL/code-scanning alerts are Critical or High. Assign owners, remediate, and rerun the workflow to verify fixes.` })
  if (failedCodeRuns) governanceRecommendations.push({ priority: 'High', title: 'Investigate failed code-quality runs', detail: `${failedCodeRuns} completed code-quality runs did not succeed. Review their GitHub Actions logs and restore a passing scan.` })
  if (hasLoadedChangeData && pendingReviews) governanceRecommendations.push({ priority: 'Medium', title: 'Clear the pending review queue', detail: `${pendingReviews} pull requests need review. Use branch protection and required reviewers to keep changes gated before merge.` })
  if (!iamUsers.length) governanceRecommendations.push({ priority: 'Medium', title: 'Load identity and access evidence', detail: 'Refresh Identity & Access Management and review user groups, assigned roles, and removal of stale accounts.' })
  if (!azureResourceManagerConnected) governanceRecommendations.push({ priority: 'Medium', title: 'Connect Azure resource inventory', detail: 'Connect an authorized Azure subscription service principal to inventory resources and include cloud configuration evidence.' })
  if (!governanceRecommendations.length) governanceRecommendations.push({ priority: 'Informational', title: 'Maintain continuous evidence collection', detail: 'Keep scheduled code scanning and periodic access reviews enabled, and reassess this report after significant changes.' })
  const governanceSummary: GovernanceSummary = {
    evidenceCount: governanceControls.filter((control) => control.status === 'Evidence available').length,
    attentionCount: governanceControls.filter((control) => control.status === 'Attention required').length,
    notAssessedCount: governanceControls.filter((control) => control.status === 'Not assessed').length,
    openAlerts: codeQualityData?.alerts.length || 0,
    pendingReviews: hasLoadedChangeData ? pendingReviews : 0,
    repositories: dashboardRepositories.length,
    generatedAt: clockNow.toLocaleString(),
  }
  const governanceReport = {
    title: 'Governance and Compliance Evidence Report',
    generatedAt: clockNow.toISOString(),
    account: user,
    dataMode: hasLiveProviders ? 'live' : 'demo',
    assuranceNote: 'Operational evidence snapshot only. No compliance framework is configured and this report is not a certification or audit opinion.',
    summary: governanceSummary,
    controls: governanceControls,
    recommendations: governanceRecommendations,
    sources: {
      github: { connected: githubConnected, repositories: liveData?.totalRepositoryCount || 0, scannedRepositories: codeQualityData?.scannedRepositoryCount || 0 },
      azureDevOps: { connected: azureConnected, organization: azureOrganization, repositories: azureData?.totalRepositoryCount || 0 },
      azureResources: azureResourceInventory ? { subscription: azureResourceInventory.subscription, resourceGroups: azureResourceInventory.resourceGroups, resources: azureResourceInventory.resources } : null,
      identityProfiles: iamUsers.map(({ username, groups, role }) => ({ username, groups, role })),
      codeQuality: codeQualityData ? { workflowRuns: codeQualityData.workflowRuns, openAlerts: codeQualityData.alerts, syncedAt: codeQualityData.syncedAt } : null,
      pullRequests: hasLoadedChangeData ? dashboardPullRequests.map(({ title, repo, author, branch, state, url }) => ({ title, repository: repo, author, branch, state, url })) : [],
      demoExamples: !hasLiveProviders ? { pullRequests: dashboardPullRequests.map(({ title, repo, author, branch, state }) => ({ title, repository: repo, author, branch, state })) } : null,
    },
  }

  function downloadGovernanceReport() {
    const reportBlob = new Blob([JSON.stringify({ ...governanceReport, generatedAt: new Date().toISOString() }, null, 2)], { type: 'application/json' })
    const downloadUrl = URL.createObjectURL(reportBlob)
    const link = document.createElement('a')
    link.href = downloadUrl
    link.download = `governance-compliance-report-${new Date().toISOString().slice(0, 10)}.json`
    document.body.append(link)
    link.click()
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(downloadUrl), 1000)
  }

  function askAgentForGovernanceRecommendations() {
    setAgentInitialPrompt(`Review this governance and compliance evidence. Give prioritized, practical recommendations with owners, verification steps, and any missing evidence. Do not claim certification.\n\n${JSON.stringify(governanceReport, null, 2)}`)
    setAccountMenuOpen(false)
    setAccountPanel('AI Agent')
  }
  const filteredRepositories = dashboardRepositories.filter((repo) => `${repo.name} ${repo.org} ${repo.provider}`.toLowerCase().includes(query.toLowerCase()))
  const filteredFindings = dashboardFindings.filter((finding) => (severityFilter === 'All severity' || finding.severity === severityFilter) && `${finding.title} ${finding.repo} ${finding.type}`.toLowerCase().includes(query.toLowerCase()))
  const chartDates = Array.from({ length: 7 }, (_, index) => {
    const date = new Date(clockNow)
    date.setDate(date.getDate() - (6 - index))
    return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' }).format(date)
  })

  async function decidePullRequest(id: number, decision: 'Approved' | 'Changes requested', repository?: string, pullNumber?: number, provider: PullRequestRow['provider'] = 'GitHub', projectId?: string, repositoryId?: string) {
    const normalizedDecision = decision === 'Approved' ? 'Approved' : 'Changes requested'
    const reviewIdentifier = Number.isFinite(pullNumber) && Number(pullNumber) > 0 ? Number(pullNumber) : id

    if (provider === 'Azure DevOps') {
      const pullRequest = azureData?.pullRequests.find((item) => item.id === id && item.repositoryId === repositoryId)
      if (!pullRequest) {
        setNotice('This Azure pull request could not be matched to a live review target.')
        return
      }
      try {
        const response = await fetch('/api/azure/review', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            projectId: projectId || pullRequest.projectId,
            repositoryId: repositoryId || pullRequest.repositoryId,
            pullRequestId: reviewIdentifier,
            decision: normalizedDecision,
          }),
        })
        const result = await response.json() as { error?: string }
        if (!response.ok) throw new Error(result.error || 'Azure DevOps rejected this review.')
        setAzureReviewStates((current) => ({ ...current, [`${pullRequest.repositoryId}:${id}`]: normalizedDecision }))
        setNotice(`Azure DevOps recorded PR #${reviewIdentifier} as ${normalizedDecision.toLowerCase()}.`)
        await refreshAzureData()
      } catch (error) {
        setNotice(error instanceof Error ? error.message : 'Could not send this review to Azure DevOps.')
      }
      window.setTimeout(() => setNotice(''), 5000)
      return
    }
    if (githubConnected) {
      const pullRequest = liveData?.pullRequests.find((item) => item.id === id)
      if (!pullRequest) {
        setNotice('This GitHub pull request is no longer available for review.')
        return
      }
      try {
        const response = await fetch('/api/github/review', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            repository: repository || pullRequest.repo,
            pullNumber: reviewIdentifier,
            decision: normalizedDecision,
          }),
        })
        const result = await response.json() as { error?: string }
        if (!response.ok) throw new Error(result.error || 'GitHub rejected this review.')
        setGithubReviewStates((current) => ({ ...current, [id]: normalizedDecision }))
        setNotice(`GitHub recorded pull request #${reviewIdentifier} as ${normalizedDecision.toLowerCase()}.`)
        await refreshLiveData()
      } catch (error) {
        setNotice(error instanceof Error ? error.message : 'Could not send this review to GitHub.')
      }
      window.setTimeout(() => setNotice(''), 5000)
      return
    }
    setPullRequests((current) => current.map((pullRequest) => pullRequest.id === id ? { ...pullRequest, state: normalizedDecision } : pullRequest))
    setNotice(`Pull request #${id} marked ${normalizedDecision.toLowerCase()}.`)
    window.setTimeout(() => setNotice(''), 3200)
  }

  function signOut() {
    if (serverAuthenticated) void fetch('/api/auth/logout', { method: 'POST' })
    setServerAuthenticated(false)
    setGithubConnected(false)
    setAzureConnected(false)
    setAzureOrganization('')
    setGithubReviewStates({})
    setAzureReviewStates({})
    setLiveData(null)
    setAzureData(null)
    setSonarCloudConnected(false)
    setSonarCloudData(null)
    setSonarCloudError('')
    setUser(null)
  }

  function updateAutoSync(enabled: boolean) {
    setAutoSync(enabled)
    localStorage.setItem('devsecops.autoSync', String(enabled))
  }

  function updateCompactRows(enabled: boolean) {
    setCompactRows(enabled)
    localStorage.setItem('devsecops.compactRows', String(enabled))
  }

  const unreadNotificationCount = notifications.filter((notification) => !notification.read).length

  function markNotificationsRead() {
    setNotifications((current) => {
      const updated = current.map((notification) => ({ ...notification, read: true }))
      localStorage.setItem('devsecops.notifications', JSON.stringify(updated))
      return updated
    })
  }

  function dismissNotification(id: string) {
    setNotifications((current) => {
      const updated = current.filter((notification) => notification.id !== id)
      localStorage.setItem('devsecops.notifications', JSON.stringify(updated))
      return updated
    })
  }

  function clearNotifications() {
    setNotifications([])
    localStorage.removeItem('devsecops.notifications')
  }

  function toggleNotifications() {
    const opening = !notificationsOpen
    setNotificationsOpen(opening)
    setAccountMenuOpen(false)
    if (opening) markNotificationsRead()
  }

  function buildDeploymentPipeline() {
    const cleanProjectName = agentConfig.projectName.trim() || 'deployment-app'
    const cleanEnvironment = agentConfig.environment.trim() || 'All environments'
    const cleanImageName = agentConfig.imageName.trim() || 'acme/deployment-app'
    const buildCommand = agentConfig.buildCommand.trim() || 'npm install && npm run build'
    const deployCommand = agentConfig.deployCommand.trim() || 'npm run start'
    const azureSubscription = agentConfig.azureSubscription.trim() || 'Production subscription'
    const resourceGroup = agentConfig.resourceGroup.trim() || 'rg-platform-prod'
    const deploymentServiceType = agentConfig.deploymentServiceType || 'App Service'
    const serviceName = agentConfig.serviceName.trim() || 'payments-api-prod'
    const environmentScope = cleanEnvironment === 'All environments' ? 'all' : cleanEnvironment

    const deployTargetSnippet = deploymentServiceType === 'Virtual Machine'
      ? `az vm run-command invoke --resource-group "${resourceGroup}" --name "${serviceName}" --command-id RunShellScript --scripts "${deployCommand}"`
      : deploymentServiceType === 'Container Apps'
        ? `az containerapp update --name "${serviceName}" --resource-group "${resourceGroup}" --image "${cleanImageName}:latest"`
        : deploymentServiceType === 'AKS'
          ? `az aks command invoke --resource-group "${resourceGroup}" --name "${serviceName}" --command "${deployCommand}" --file -`
          : `az webapp deploy --resource-group "${resourceGroup}" --name "${serviceName}" --src-path . --type zip`

    if (agentProvider === 'GitHub Actions') {
      const pipeline = `name: Deploy ${cleanProjectName}

on:
  push:
    branches: [main]
  workflow_dispatch:

jobs:
  build-and-deploy:
    runs-on: ubuntu-latest
    environment: ${cleanEnvironment}
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Azure login
        uses: azure/login@v2
        with:
          creds: \${{ secrets.AZURE_CREDENTIALS }}

      - name: Set up Node.js
        uses: actions/setup-node@v4
        with:
          node-version: 20

      - name: Install dependencies
        run: ${buildCommand}

      - name: Build app
        run: ${buildCommand}

${sonarCloudConnected ? `      - name: Analyze with SonarCloud
        uses: SonarSource/sonarqube-scan-action@v5
        env:
          SONAR_TOKEN: \${{ secrets.SONAR_TOKEN }}
        with:
          args: >-
            -Dsonar.organization=${sonarCloudData?.organization || sonarCloudOrganizationInput}
            -Dsonar.projectKey=${sonarCloudData?.projectKey || sonarCloudProjectKeyInput}
` : ''}

      - name: Deploy to Azure ${deploymentServiceType}
        run: |
          az account set --subscription "${azureSubscription}"
          echo "Deploying ${cleanProjectName} to ${resourceGroup}/${serviceName} in ${environmentScope}"
          ${deployTargetSnippet}
`
      setGeneratedPipeline(pipeline)
      addNotification('AI deployment workflow created', `GitHub Actions pipeline generated for ${cleanProjectName}.`)
      setNotice('GitHub Actions deployment workflow generated.')
      return
    }

    const pipeline = `trigger:
- main

pool:
  vmImage: ubuntu-latest

variables:
  imageName: ${cleanImageName}
  environment: ${cleanEnvironment}
  resourceGroup: ${resourceGroup}
  serviceName: ${serviceName}
  serviceType: ${deploymentServiceType}
  subscription: ${azureSubscription}

stages:
- stage: Build
  jobs:
  - job: BuildApp
    steps:
    - checkout: self
    - task: NodeTool@0
      inputs:
        versionSpec: '20.x'
${sonarCloudConnected ? `    - task: SonarCloudPrepare@3
      inputs:
        SonarCloud: SonarCloud
        organization: '${sonarCloudData?.organization || sonarCloudOrganizationInput}'
        scannerMode: CLI
        configMode: manual
        cliProjectKey: '${sonarCloudData?.projectKey || sonarCloudProjectKeyInput}'
        cliProjectName: '${sonarCloudData?.projectName || agentConfig.projectName}'
` : ''}
    - script: |
        ${buildCommand}
      displayName: Install and build app
${sonarCloudConnected ? `    - task: SonarCloudAnalyze@3
      displayName: Run SonarCloud analysis
    - task: SonarCloudPublish@3
      inputs:
        pollingTimeoutSec: '300'
` : ''}

- stage: Deploy
  dependsOn: Build
  jobs:
  - deployment: DeployToEnvironment
    environment: ${cleanEnvironment}
    strategy:
      runOnce:
        deploy:
          steps:
          - script: |
              az account set --subscription "$(subscription)"
              echo "Deploying $(serviceName) as $(serviceType) in $(resourceGroup) for ${environmentScope}"
              ${deployTargetSnippet}
            displayName: Deploy application to Azure
`
    setGeneratedPipeline(pipeline)
    addNotification('AI deployment pipeline created', `Azure DevOps YAML generated for ${cleanProjectName}.`)
    setNotice('Azure DevOps deployment pipeline generated.')
  }

  async function loadIamUsers() {
    setIamLoading(true)
    setIamError('')
    try {
      const response = await fetch('/api/users')
      const result = await response.json() as { users?: IdentityUser[]; error?: string }
      if (!response.ok) throw new Error(result.error || 'Could not load user profiles.')
      setIamUsers(result.users || [])
    } catch (error) {
      setIamError(error instanceof Error ? error.message : 'Could not load user profiles.')
    } finally {
      setIamLoading(false)
    }
  }

  async function updateUserRole(targetId: string, role: 'reader' | 'admin', notify = true) {
    const response = await fetch(`/api/users/${targetId}/role`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role }),
    })
    const result = await response.json() as { error?: string; role?: string }
    if (!response.ok) throw new Error(result.error || 'Could not update role.')
    setIamUsers((current) => current.map((entry) => entry.id === targetId ? { ...entry, role } : entry))
    setNotice(`Role updated to ${result.role || role}.`)
    if (notify) addNotification('IAM role updated', `Access role set to ${result.role || role}.`)
  }

  async function updateUsername(targetId: string, username: string, notify = true) {
    const response = await fetch(`/api/users/${targetId}/username`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username }),
    })
    const result = await response.json() as { error?: string; username?: string }
    if (!response.ok) throw new Error(result.error || 'Could not update username.')
    setIamUsers((current) => current.map((entry) => entry.id === targetId ? { ...entry, username: result.username || username } : entry))
    setNotice('Username updated.')
    if (notify) addNotification('IAM username updated', `Username changed to ${result.username || username}.`)
  }

  function beginIamEdit(entry: IdentityUser) {
    setIamDrafts((current) => ({
      ...current,
      [entry.id]: { username: entry.username, role: entry.role },
    }))
  }

  function cancelIamEdit(targetId: string) {
    setIamDrafts((current) => {
      const next = { ...current }
      delete next[targetId]
      return next
    })
  }

  async function saveIamUser(entry: IdentityUser) {
    const draft = iamDrafts[entry.id]
    if (!draft) return
    const trimmedUsername = draft.username.trim()
    if (!trimmedUsername) {
      setNotice('Username cannot be empty.')
      addNotification('IAM validation failed', 'Username cannot be empty.', 'warning')
      return
    }

    setIamSaving((current) => ({ ...current, [entry.id]: true }))
    try {
      const usernameChanged = trimmedUsername !== entry.username
      const roleChanged = draft.role !== entry.role

      if (usernameChanged) {
        await updateUsername(entry.id, trimmedUsername, false)
      }
      if (roleChanged) {
        await updateUserRole(entry.id, draft.role, false)
      }

      if (!usernameChanged && !roleChanged) {
        cancelIamEdit(entry.id)
        return
      }

      const detail = roleChanged && usernameChanged
        ? `${trimmedUsername} saved with ${draft.role} access.`
        : roleChanged
          ? `Role updated to ${draft.role} for ${entry.username}.`
          : `Username saved as ${trimmedUsername}.`

      addNotification('IAM profile saved', detail)
      setNotice(detail)
      cancelIamEdit(entry.id)
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Could not save user profile.'
      setNotice(message)
      addNotification('IAM save failed', message, 'warning')
    } finally {
      setIamSaving((current) => {
        const next = { ...current }
        delete next[entry.id]
        return next
      })
    }
  }

  async function resetUserPassword(targetId: string) {
    const nextPassword = window.prompt('Enter a new password for this user (8–128 chars):')
    if (!nextPassword) return
    const response = await fetch(`/api/users/${targetId}/reset-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: nextPassword }),
    })
    const result = await response.json() as { error?: string }
    if (!response.ok) throw new Error(result.error || 'Could not reset password.')
    setNotice('Password reset for this user.')
    addNotification('IAM password reset', 'Password reset for this user was completed.')
  }

  async function deleteUser(targetId: string) {
    const target = iamUsers.find((entry) => entry.id === targetId)
    if (!target) return
    const confirmed = window.confirm(`Delete user "${target.username}"? This action cannot be undone.`)
    if (!confirmed) return
    const response = await fetch(`/api/users/${targetId}`, { method: 'DELETE' })
    const result = await response.json() as { error?: string; username?: string }
    if (!response.ok) throw new Error(result.error || 'Could not delete this user.')
    setIamUsers((current) => current.filter((entry) => entry.id !== targetId))
    if (target.username === user) {
      signOut()
    }
    setNotice(`User ${result.username || target.username} deleted.`)
    addNotification('IAM user deleted', `User ${result.username || target.username} was removed from access management.`)
  }

  async function connectDashboardGitHub(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const token = dashboardGithubToken
    setDashboardGithubToken('')
    setDashboardGithubConnecting(true)
    setDashboardGithubError('')
    try {
      const response = await fetch('/api/github/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token }),
      })
      const result = await response.json() as { githubUser?: { name: string; login: string }; error?: string }
      if (!response.ok || !result.githubUser) throw new Error(result.error || 'Could not verify GitHub token.')
      setGithubReviewStates({})
      setLiveData(null)
      setLiveDataLoading(true)
      setGithubConnected(true)
      setGithubDialogOpen(false)
      setNotice(`GitHub connected as ${result.githubUser.login}.`)
      window.setTimeout(() => setNotice(''), 5000)
    } catch (error) {
      setDashboardGithubError(error instanceof Error ? error.message : 'Could not connect to GitHub.')
    } finally {
      setDashboardGithubConnecting(false)
    }
  }

  async function connectDashboardAzure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const token = dashboardAzureToken
    setDashboardAzureToken('')
    setDashboardAzureConnecting(true)
    setDashboardAzureError('')
    try {
      const response = await fetch('/api/azure/connect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ organization: dashboardAzureOrganization, token }),
      })
      const result = await response.json() as { organization?: string; error?: string }
      if (!response.ok || !result.organization) throw new Error(result.error || 'Could not verify Azure DevOps PAT.')
      setAzureOrganization(result.organization)
      setAzureReviewStates({})
      setAzureData(null)
      setAzureDataLoading(true)
      setAzureConnected(true)
      setAzureDialogOpen(false)
      setNotice(`Azure DevOps connected to ${result.organization}.`)
      window.setTimeout(() => setNotice(''), 5000)
    } catch (error) {
      setDashboardAzureError(error instanceof Error ? error.message : 'Could not connect to Azure DevOps.')
    } finally {
      setDashboardAzureConnecting(false)
    }
  }

  async function disconnectAzure() {
    await fetch('/api/azure/disconnect', { method: 'POST' })
    setAzureConnected(false)
    setAzureOrganization('')
    setAzureData(null)
    setAzureReviewStates({})
    setAzureDialogOpen(false)
  }

  return (
    <div className={`app-shell ${compactRows ? 'compact-rows' : ''}`}>
      {sonarCloudDialogOpen && <div className="account-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setSonarCloudDialogOpen(false) }}><section className="account-dialog github-connect-dialog sonarcloud-dialog" role="dialog" aria-modal="true" aria-labelledby="sonarcloud-dialog-title"><header><div><span className="panel-kicker">CODE QUALITY</span><h2 id="sonarcloud-dialog-title">{sonarCloudConnected ? 'SonarCloud project' : 'Connect SonarCloud'}</h2></div><button className="icon-button" aria-label="Close SonarCloud dialog" onClick={() => setSonarCloudDialogOpen(false)}><X size={18} /></button></header><div className="github-connection-body">{sonarCloudConnected && sonarCloudData ? <><div className="sonar-quality-gate"><span className={`sonar-gate-indicator ${sonarCloudData.qualityGate.toLowerCase()}`} /><div><strong>{sonarCloudData.qualityGate === 'OK' ? 'Quality gate passed' : 'Quality gate failed'}</strong><small>{sonarCloudData.projectName} · {sonarCloudData.projectKey}</small></div><a className="link-button" href={sonarCloudData.projectUrl} target="_blank" rel="noreferrer">Open report</a></div><div className="sonar-metric-grid"><div><strong>{sonarCloudData.measures.bugs}</strong><span>Bugs</span></div><div><strong>{sonarCloudData.measures.vulnerabilities}</strong><span>Vulnerabilities</span></div><div><strong>{sonarCloudData.measures.codeSmells}</strong><span>Code smells</span></div><div><strong>{sonarCloudData.measures.coverage == null ? '—' : `${sonarCloudData.measures.coverage}%`}</strong><span>Coverage</span></div><div><strong>{sonarCloudData.measures.duplicatedLinesDensity == null ? '—' : `${sonarCloudData.measures.duplicatedLinesDensity}%`}</strong><span>Duplications</span></div><div><strong>{sonarCloudData.measures.linesOfCode.toLocaleString()}</strong><span>Lines of code</span></div></div><div className="sonar-dialog-actions"><span>Latest analysis {sonarCloudData.analyzedAt ? relativeTime(sonarCloudData.analyzedAt) : 'date unavailable'}</span><button className="outline-button small-outline" onClick={() => void refreshSonarCloudData()} disabled={sonarCloudLoading}>{sonarCloudLoading ? 'Refreshing…' : 'Refresh results'}</button><button className="link-button" onClick={() => void disconnectSonarCloud().then(() => setSonarCloudDialogOpen(false)).catch((error) => setSonarCloudError(error instanceof Error ? error.message : 'Could not disconnect SonarCloud.'))}>Disconnect</button></div></> : <form className="dashboard-pat-form" onSubmit={(event) => void connectSonarCloud(event)}><p>Connect a SonarCloud project to publish its latest quality gate and code metrics here.</p><label htmlFor="sonarcloud-organization">Organization key</label><input id="sonarcloud-organization" required value={sonarCloudOrganizationInput} onChange={(event) => setSonarCloudOrganizationInput(event.target.value)} placeholder="your-organization" autoComplete="off"/><label htmlFor="sonarcloud-project">Project key</label><input id="sonarcloud-project" required value={sonarCloudProjectKeyInput} onChange={(event) => setSonarCloudProjectKeyInput(event.target.value)} placeholder="organization_project" autoComplete="off"/><label htmlFor="sonarcloud-token">SonarCloud user token</label><input id="sonarcloud-token" required type="password" value={sonarCloudTokenInput} onChange={(event) => setSonarCloudTokenInput(event.target.value)} autoComplete="new-password"/><small>The token is sent to the backend and stored encrypted; it is never saved in browser storage.</small>{sonarCloudConnectError && <span className="pat-error" role="alert">{sonarCloudConnectError}</span>}<button className="submit-button" type="submit" disabled={sonarCloudConnecting}>{sonarCloudConnecting ? 'Connecting…' : 'Connect and load results'}</button></form>}{sonarCloudError && <div className="pat-error" role="alert">{sonarCloudError}</div>}</div><footer><button className="outline-button" onClick={() => setSonarCloudDialogOpen(false)}>Done</button></footer></section></div>}
      <aside className={`sidebar ${mobileNavOpen ? 'sidebar-open' : ''}`}>
        <div className="sidebar-brand"><span className="brand-mark"><ShieldCheck size={18} /></span><span className="brand-name">DevSecOps Copilot</span><button className="sidebar-close" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)}><X size={18} /></button></div>
        <div className="workspace-switch"><div className="workspace-icon">A</div><div><span className="workspace-label">WORKSPACE</span><strong>Acme Engineering</strong></div><ChevronDown size={15} /></div>
        <div className="nav-caption">WORKSPACE</div>
        <nav className="side-nav" aria-label="Main navigation">{navItems.map(({ label, icon: Icon }) => <button key={label} className={`nav-item ${section === label ? 'active' : ''}`} onClick={() => { setSection(label); setMobileNavOpen(false); if (label === 'Code Quality' || label === 'Governance') void refreshCodeQuality(); if (label === 'Governance') void loadIamUsers() }}><Icon size={17} /><span>{label}</span>{label === 'Pull requests' && <span className="nav-count">{pendingReviews}</span>}</button>)}</nav>
        <div className="nav-caption integrations-caption">CONNECTED SOURCES</div>
        <button className="source-link source-link-action" aria-label={githubConnected ? 'Manage GitHub connection' : 'Connect GitHub'} onClick={() => { setDashboardGithubToken(''); setDashboardGithubError(''); setGithubDialogOpen(true) }}><span className="source-icon github-source"><GitBranch size={15} /></span><span>GitHub</span><span className={`connection-dot ${githubConnected ? '' : 'disconnected-dot'}`} /></button>
        <button className="source-link source-link-action" aria-label={azureConnected ? 'Manage Azure DevOps connection' : 'Connect Azure DevOps'} onClick={() => { setDashboardAzureOrganization(azureOrganization); setDashboardAzureToken(''); setDashboardAzureError(''); setAzureDialogOpen(true) }}><span className="source-icon azure-source"><Cloud size={15} /></span><span>Azure DevOps</span><span className={`connection-dot ${azureConnected ? '' : 'disconnected-dot'}`} /></button>
        <button className="source-link source-link-action" aria-label={sonarCloudConnected ? 'Manage SonarCloud connection' : 'Connect SonarCloud'} onClick={() => { setSonarCloudConnectError(''); setSonarCloudDialogOpen(true) }}><span className="source-icon sonarcloud-source"><Activity size={15} /></span><span>SonarCloud</span><span className={`connection-dot ${sonarCloudConnected ? '' : 'disconnected-dot'}`} /></button>
        <div className="nav-caption integrations-caption">AI ASSISTANCE</div>
        <button className="source-link source-link-action" aria-label="Open Decop" onClick={() => { setAccountMenuOpen(false); setAgentInitialPrompt(''); setAccountPanel('AI Agent') }}><span className="source-icon azure-source"><Activity size={15} /></span><span>Decop</span><ChevronRight size={14} /></button>
        <div className="sidebar-bottom"><button className="help-link"><CircleHelp size={16} /> Help center <ArrowUpRight size={13} /></button><div className="profile"><button className="profile-trigger" aria-label="Open account menu" aria-expanded={accountMenuOpen} onClick={() => { setNotificationsOpen(false); setAccountMenuOpen((open) => !open) }}><div className="profile-avatar">{user.slice(0, 1).toUpperCase()}</div><div className="profile-info"><strong>{user}</strong><span>{githubConnected && azureConnected ? 'GitHub + Azure account' : githubConnected ? 'GitHub account' : azureConnected ? 'Azure DevOps account' : 'DevSecOps Copilot account'}</span></div><ChevronRight size={14} /></button><button className="icon-button logout-button" title="Sign out" aria-label="Sign out" onClick={signOut}><LogOut size={16} /></button></div></div>
      </aside>
      {mobileNavOpen && <button className="nav-scrim" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)} />}
      <main className="main-area">
        <header className="topbar"><div className="topbar-left"><button className="icon-button mobile-menu" aria-label="Open navigation" onClick={() => setMobileNavOpen(true)}><Menu size={19} /></button><span className="breadcrumb">Workspace</span><span className="breadcrumb-slash">/</span><strong>{section}</strong></div><div className="topbar-right"><div className="sync-status"><span className="connection-dot" /> {githubConnected && azureConnected ? 'GitHub + Azure connected' : githubConnected ? liveDataLoading ? 'Syncing GitHub' : 'GitHub connected' : azureConnected ? azureDataLoading ? 'Syncing Azure DevOps' : 'Azure DevOps connected' : 'Demo workspace'} <span className="sync-time">{liveData ? relativeTime(liveData.syncedAt) : azureData ? relativeTime(azureData.syncedAt) : ''}</span></div><button className="icon-button notification-button" aria-label="Notifications" aria-expanded={notificationsOpen} onClick={toggleNotifications}><Bell size={17} />{unreadNotificationCount > 0 && <span className="notification-badge">{unreadNotificationCount > 9 ? '9+' : unreadNotificationCount}</span>}</button><button className="top-avatar-button" aria-label="Open account menu" aria-haspopup="menu" aria-expanded={accountMenuOpen} onClick={() => { setNotificationsOpen(false); setAccountMenuOpen((open) => !open) }}>{user.slice(0, 1).toUpperCase()}</button></div></header>
        {notificationsOpen && <><button className="account-menu-dismiss" aria-label="Close notifications" onClick={() => setNotificationsOpen(false)} /><section className="notifications-popover" role="region" aria-label="Notifications"><header><div><strong>Notifications</strong><small>{unreadNotificationCount ? `${unreadNotificationCount} unread` : 'All caught up'}</small></div>{notifications.length > 0 && <button className="link-button" onClick={clearNotifications}>Clear all</button>}</header>{notifications.length ? <div className="notifications-list">{notifications.map((notification) => <article className={`notification-item ${notification.level} ${notification.read ? 'read' : ''}`} key={notification.id}><span className="notification-status"><i /></span><div><strong>{notification.title}</strong><p>{notification.detail}</p><time dateTime={notification.createdAt}>{relativeTime(notification.createdAt)}</time></div><button className="notification-dismiss" aria-label={`Dismiss ${notification.title}`} onClick={() => dismissNotification(notification.id)}><X size={14} /></button></article>)}</div> : <div className="notifications-empty"><Bell size={20} /><span>No notifications yet</span><small>Sync a connected source to see updates here.</small></div>}</section></>}
        {accountMenuOpen && <><button className="account-menu-dismiss" aria-label="Close account menu" onClick={() => setAccountMenuOpen(false)} /><div className="account-menu" role="menu"><div className="account-menu-user"><span className="profile-avatar">{user.slice(0, 1).toUpperCase()}</span><span><strong>{user}</strong><small>{githubConnected && azureConnected ? 'GitHub + Azure connected' : githubConnected ? 'GitHub-connected account' : azureConnected ? `Azure DevOps · ${azureOrganization}` : 'DevSecOps Copilot account'}</small></span></div><div className="account-menu-divider" /><button role="menuitem" onClick={() => { setAccountMenuOpen(false); setAccountPanel('Profile') }}><UserRound size={16} /> Profile <ChevronRight size={14} /></button><button role="menuitem" onClick={() => { setAccountMenuOpen(false); setAccountPanel('Settings') }}><Settings size={16} /> Settings <ChevronRight size={14} /></button><button role="menuitem" onClick={() => { setAccountMenuOpen(false); setAccountPanel('IAM') }}><KeyRound size={16} /> Identity &amp; Access Management <ChevronRight size={14} /></button><div className="account-menu-divider" /><button className="account-menu-signout" role="menuitem" onClick={signOut}><LogOut size={16} /> Sign out</button></div></>}
        <div className="page-content">
          <div className="page-heading"><div><div className="page-kicker"><span>{formatLocalDate(clockNow).toUpperCase()}</span><span className="kicker-divider" /><span>{formatLocalTime(clockNow)}</span><span className="kicker-divider" /><span>{hasLiveProviders ? githubConnected && azureConnected ? 'LIVE GITHUB + AZURE DATA' : githubConnected ? 'LIVE GITHUB DATA' : 'LIVE AZURE DEVOPS DATA' : 'SECURITY OVERVIEW'}</span></div><h1>{section === 'Overview' ? `${getTimeOfDayGreeting(clockNow)}, ${user.split(' ')[0]}.` : section}</h1><p>{section === 'Overview' ? 'Here’s your engineering security posture at a glance.' : section === 'Repositories' ? 'Monitor code health and security across connected sources.' : section === 'Findings' ? 'Prioritized issues detected across your repositories.' : 'Review and decide on changes waiting for your team.'}</p></div><button className={`outline-button ${liveDataLoading || azureDataLoading ? 'scan-cancel-button' : ''}`} onClick={() => { if (liveDataLoading || azureDataLoading) { cancelScans(); return } if (githubConnected) void refreshLiveData(); if (azureConnected) void refreshAzureData(); if (!hasLiveProviders) setNotice('A fresh demo scan has been queued.') }}><Activity size={15} /> {liveDataLoading || azureDataLoading ? 'Cancel scan' : 'Scan now'}</button></div>
          {liveDataError && <div className="data-warning" role="alert"><AlertTriangle size={15} />{liveDataError}<button onClick={() => void refreshLiveData()}>Retry</button></div>}
          {azureDataError && <div className="data-warning" role="alert"><AlertTriangle size={15} />{azureDataError}<button onClick={() => void refreshAzureData()}>Retry</button></div>}
          {liveData?.unavailable.length ? <div className="data-warning"><LockKeyhole size={15} />GitHub did not return these features (permission or feature may be unavailable): {liveData.unavailable.join(', ')}. Check the PAT's repository access and feature permissions.</div> : null}
          {githubConnected && liveData && <div className="live-caption"><span className="connection-dot" /> GitHub synced {relativeTime(liveData.syncedAt)} · security alerts checked in {liveData.scannedRepositoryCount} of {liveData.totalRepositoryCount} repositories</div>}
          {azureConnected && azureData && <div className="live-caption"><span className="connection-dot" /> Azure DevOps · {azureData.organization} · synced {relativeTime(azureData.syncedAt)} · {azureData.projects.length} projects{azureData.unavailable.length ? ` · ${azureData.unavailable.join('; ')}` : ''}</div>}
          {notice && <div className="toast" role="status"><Check size={16} />{notice}<button className="icon-button" aria-label="Dismiss notification" onClick={() => setNotice('')}><X size={15} /></button></div>}
          {section === 'Governance' && <GovernancePage controls={governanceControls} recommendations={governanceRecommendations} summary={governanceSummary} loading={codeQualityLoading || iamLoading} demoMode={!hasLiveProviders} onDownload={downloadGovernanceReport} onAskAgent={askAgentForGovernanceRecommendations} />}
          {section === 'Code Quality' && <section className="panel full-panel code-quality-panel">
            <div className="panel-heading"><div><div className="panel-kicker">GITHUB CODE SCANNING</div><h2>Code quality results</h2></div><button className="outline-button small-outline" onClick={() => void refreshCodeQuality()} disabled={!githubConnected || codeQualityLoading}><Activity size={14} />{codeQualityLoading ? 'Refreshing…' : 'Refresh results'}</button></div>
            {!githubConnected ? <div className="empty-state">Connect GitHub to load CodeQL workflow runs and code-scanning alerts.<button className="outline-button small-outline" onClick={() => setGithubDialogOpen(true)}>Connect GitHub</button></div> : <>
              {codeQualityError && <div className="data-warning" role="alert"><AlertTriangle size={15} />{codeQualityError}</div>}
              {codeQualityLoading && !codeQualityData && <div className="empty-state">Loading CodeQL results from GitHub…</div>}
              {codeQualityData && <>
                {codeQualityData.unavailable.length > 0 && <div className="data-warning"><LockKeyhole size={15} />Some GitHub results are unavailable: {codeQualityData.unavailable.join('; ')}. Check the connected token’s Actions read and code-scanning alert permissions.</div>}
                <div className="code-quality-metrics"><div><span>Open code alerts</span><strong>{codeQualityData.alerts.length}</strong></div><div><span>Workflow runs</span><strong>{codeQualityData.workflowRuns.length}</strong></div><div><span>Repositories checked</span><strong>{codeQualityData.scannedRepositoryCount}/{codeQualityData.totalRepositoryCount}</strong></div></div>
                <div className="code-quality-subsection"><div className="code-quality-subheading"><h3>CodeQL workflow runs</h3><span>Latest runs from connected repositories</span></div>
                  {codeQualityData.workflowRuns.length ? <div className="code-quality-run-list">{codeQualityData.workflowRuns.map((run) => <a className="code-quality-run" key={`${run.repo}-${run.id}`} href={run.url} target="_blank" rel="noreferrer"><span className={`quality-run-state ${run.conclusion || run.status}`}>{run.conclusion || run.status}</span><span className="quality-run-main"><strong>{run.workflow}</strong><small>{run.repo} · {run.branch || 'unknown branch'} · {run.commit}</small></span><time>{relativeTime(run.updatedAt)}</time><ArrowUpRight size={14} /></a>)}</div> : <div className="empty-state">No completed CodeQL workflow runs found. Check that the workflow is enabled and its name contains CodeQL or CodeQIL.</div>}
                </div>
                <div className="code-quality-subsection"><div className="code-quality-subheading"><h3>Open code-scanning alerts</h3><span>Findings reported by GitHub code scanning</span></div>
                  {codeQualityData.alerts.length ? <div className="code-quality-alert-list">{codeQualityData.alerts.map((alert) => <a className="code-quality-alert" key={`${alert.repo}-${alert.id}`} href={alert.url} target="_blank" rel="noreferrer"><span className={`severity-pill ${alert.severity.toLowerCase()}`}>{alert.severity}</span><span className="quality-alert-main"><strong>{alert.rule}</strong><small>{alert.repo} · {alert.path}{alert.line ? `:${alert.line}` : ''} · {alert.tool}</small><span>{alert.message}</span></span><ArrowUpRight size={14} /></a>)}</div> : <div className="empty-state">No open code-scanning alerts were returned.</div>}
                </div>
              </>}
            </>}
          </section>}
          {section === 'Overview' && <>
            <section className="metric-grid" aria-label="Security metrics">
              <article className="metric-card"><div className="metric-top"><span>SECURITY SCORE</span><span className="metric-icon score-icon"><ShieldCheck size={17} /></span></div><div className="metric-value">{hasLiveProviders ? '—' : '94'}<span className="metric-unit">{hasLiveProviders ? '' : '/100'}</span></div><div className={`metric-foot ${hasLiveProviders ? 'neutral' : 'positive'}`}>{hasLiveProviders ? 'Scoring model not configured' : <><ArrowUpRight size={14} /> 6 points <span>vs. last month</span><div className="sparkline green-spark"><i /><i /><i /><i /><i /><i /><i /><i /></div></>}</div></article>
              <article className="metric-card"><div className="metric-top"><span>OPEN FINDINGS</span><span className="metric-icon finding-icon"><ShieldAlert size={17} /></span></div><div className="metric-value">{findingCount}</div><div className="metric-foot negative">{githubConnected ? <><ShieldAlert size={14} /> Live GitHub alerts</> : azureConnected ? 'Azure security alerts not loaded' : <><ArrowDown size={14} /> 4 findings <span>resolved this week</span><div className="sparkline coral-spark"><i /><i /><i /><i /><i /><i /><i /><i /></div></>}</div></article>
              <article className="metric-card"><div className="metric-top"><span>REPOSITORIES</span><span className="metric-icon repo-icon"><Code2 size={17} /></span></div><div className="metric-value">{repoCount}</div><div className="metric-foot neutral">{hasLiveProviders ? <>{githubConnected && <span className="provider-mini"><GitBranch size={13} /> {liveData?.totalRepositoryCount || 0}</span>}{azureConnected && <span className="provider-mini"><Cloud size={14} /> {azureData?.totalRepositoryCount || 0}</span>}<span>live repositories</span></> : <><span className="provider-mini"><GitBranch size={13} /> 7</span><span className="provider-mini"><Cloud size={14} /> 5</span><span>demo repositories</span></>}</div></article>
              <article className="metric-card"><div className="metric-top"><span>PENDING REVIEWS</span><span className="metric-icon review-icon"><GitPullRequest size={17} /></span></div><div className="metric-value">{pendingReviews.toString().padStart(2, '0')}</div><div className="metric-foot review-foot"><Clock3 size={14} /> Oldest waiting <strong>1h 24m</strong></div></article>
            </section>
            <section className="panel sonar-summary-panel" aria-label="SonarCloud code quality">
              <div className="panel-heading"><div><div className="panel-kicker">CODE QUALITY</div><h2>{sonarCloudData?.projectName || 'SonarCloud analysis'}</h2></div><div className="sonar-summary-actions">{sonarCloudConnected && <button className="outline-button small-outline" onClick={() => void refreshSonarCloudData()} disabled={sonarCloudLoading}>{sonarCloudLoading ? 'Refreshing…' : 'Refresh results'}</button>}<button className="link-button" onClick={() => setSonarCloudDialogOpen(true)}>{sonarCloudConnected ? 'Project settings' : 'Connect SonarCloud'} <ArrowRight size={14} /></button></div></div>
              {sonarCloudError && <div className="data-warning" role="alert"><AlertTriangle size={15} />{sonarCloudError}</div>}
              {sonarCloudData ? <><div className="sonar-overview-gate"><span className={`sonar-gate-indicator ${sonarCloudData.qualityGate.toLowerCase()}`} /><strong>{sonarCloudData.qualityGate === 'OK' ? 'Quality gate passed' : 'Quality gate failed'}</strong><a href={sonarCloudData.projectUrl} target="_blank" rel="noreferrer">View SonarCloud report <ArrowUpRight size={13} /></a><small>Analysis {sonarCloudData.analyzedAt ? relativeTime(sonarCloudData.analyzedAt) : `synced ${relativeTime(sonarCloudData.syncedAt)}`}</small></div><div className="sonar-overview-metrics"><div><strong>{sonarCloudData.measures.bugs}</strong><span>Bugs</span></div><div><strong>{sonarCloudData.measures.vulnerabilities}</strong><span>Vulnerabilities</span></div><div><strong>{sonarCloudData.measures.codeSmells}</strong><span>Code smells</span></div><div><strong>{sonarCloudData.measures.coverage == null ? '—' : `${sonarCloudData.measures.coverage}%`}</strong><span>Coverage</span></div><div><strong>{sonarCloudData.measures.duplicatedLinesDensity == null ? '—' : `${sonarCloudData.measures.duplicatedLinesDensity}%`}</strong><span>Duplications</span></div></div></> : <div className="sonar-overview-empty">{sonarCloudConnected ? 'Loading the latest SonarCloud analysis…' : 'Connect a SonarCloud project to publish its quality gate and code metrics here.'}</div>}
            </section>
            <section className="content-grid">
              <div className="panel findings-panel"><div className="panel-heading"><div><div className="panel-kicker">NEEDS ATTENTION</div><h2>Priority findings</h2></div><button className="link-button" onClick={() => setSection('Findings')}>View all <ArrowRight size={14} /></button></div><div className="finding-list">{dashboardFindings.slice(0, 3).map((finding) => <div className="finding-row" key={`${finding.repo}-${finding.title}`}><span className={`severity-mark ${finding.severity.toLowerCase()}`}><AlertTriangle size={15} /></span><div className="finding-copy"><strong>{finding.title}</strong><span>{finding.repo}<b>·</b>{finding.file}</span></div><span className={`severity-pill ${finding.severity.toLowerCase()}`}>{finding.severity}</span></div>)}</div><button className="panel-footer-link" onClick={() => setSection('Findings')}>Explore all findings <ArrowRight size={14} /></button></div>
              <div className={`panel posture-panel ${hasLiveProviders ? 'live-posture-panel' : ''}`}><div className="panel-heading"><div><div className="panel-kicker">LAST 7 DAYS</div><h2>Posture trend</h2></div><button className="icon-button more-button" title="More posture options" aria-label="More posture options"><SlidersHorizontal size={16} /></button></div><div className="chart-summary"><strong>94<span>/100</span></strong><span className="chart-change"><ArrowUpRight size={14} /> 6.2%</span><span className="chart-period">vs. previous week</span></div><div className="chart" aria-label="Security score increased over the last seven days"><div className="chart-y-labels"><span>100</span><span>75</span><span>50</span><span>25</span></div><div className="chart-plot"><div className="chart-gridlines"><i /><i /><i /><i /></div><svg viewBox="0 0 540 150" preserveAspectRatio="none" role="img" aria-label="Rising trend line"><defs><linearGradient id="chartFill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#4f9a79" stopOpacity=".19" /><stop offset="100%" stopColor="#4f9a79" stopOpacity="0" /></linearGradient></defs><path className="chart-area" d="M0 115 C36 104 48 110 75 94 S126 102 154 84 S197 79 230 86 S275 68 307 69 S351 57 385 65 S425 42 462 48 S510 25 540 17 L540 150 L0 150 Z" /><path className="chart-line" d="M0 115 C36 104 48 110 75 94 S126 102 154 84 S197 79 230 86 S275 68 307 69 S351 57 385 65 S425 42 462 48 S510 25 540 17" /><circle cx="540" cy="17" r="4" /></svg><div className="chart-x-labels">{chartDates.map((date, index) => <span key={`${date}-${index}`}>{index === chartDates.length - 1 ? 'Today' : date}</span>)}</div></div></div><div className="chart-legend"><span><i /> Security score</span><span><i /> Baseline</span></div></div>
            </section>
            {githubConnected && <section className="panel live-severity-panel"><div className="panel-heading"><div><div className="panel-kicker">LIVE GITHUB ALERTS</div><h2>Open alerts by severity</h2></div><span className="live-alert-total">{findingCount} total</span></div><div className="live-severity-grid">{(['Critical', 'High', 'Medium', 'Low'] as const).map((severity) => <div className="live-severity-item" key={severity}><span className={`severity-pill ${severity.toLowerCase()}`}>{severity}</span><strong>{severityCounts[severity]}</strong></div>)}</div></section>}
            <section className="panel pull-panel"><div className="panel-heading"><div><div className="panel-kicker">TEAM WORKFLOW</div><h2>Pull requests awaiting review <span className="heading-count">{pendingReviews}</span></h2></div><button className="link-button" onClick={() => setSection('Pull requests')}>View queue <ArrowRight size={14} /></button></div><PullRequestTable pullRequests={dashboardPullRequests.slice(0, 2)} onDecision={decidePullRequest} /></section>
            <section className="panel repo-panel"><div className="panel-heading"><div><div className="panel-kicker">CONNECTED SOURCES</div><h2>Repository health</h2></div><button className="link-button" onClick={() => setSection('Repositories')}>All repositories <ArrowRight size={14} /></button></div><RepositoryTable rows={dashboardRepositories.slice(0, 3)} /></section>
          </>}
          {section === 'Repositories' && <section className="panel full-panel"><div className="table-toolbar"><div className="search-box"><Search size={16} /><input aria-label="Search repositories" placeholder="Search repositories" value={query} onChange={(event) => setQuery(event.target.value)} /></div><span className="result-count">{filteredRepositories.length} repositories</span></div>{hasLiveProviders && (githubConnected && liveDataLoading || azureConnected && azureDataLoading) && !liveData && !azureData ? <div className="empty-state">Loading repositories from connected providers…</div> : filteredRepositories.length ? <RepositoryTable rows={filteredRepositories} /> : <div className="empty-state">No repositories returned for the connected sources.</div>}</section>}
          {section === 'Findings' && <section className="panel full-panel"><div className="table-toolbar"><div className="search-box"><Search size={16} /><input aria-label="Search findings" placeholder="Search findings or repositories" value={query} onChange={(event) => setQuery(event.target.value)} /></div><select aria-label="Filter by severity" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}><option>All severity</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select><span className="result-count">{filteredFindings.length} findings</span></div><div className="data-table finding-table"><div className="table-head finding-table-row"><span>FINDING</span><span>SEVERITY</span><span>TYPE</span><span>REPOSITORY</span><span>DETECTED</span></div>{filteredFindings.map((finding) => <div className="table-row finding-table-row" key={`${finding.repo}-${finding.title}`}><span className="table-main"><span className={`severity-mark ${finding.severity.toLowerCase()}`}><AlertTriangle size={14} /></span><span><strong>{finding.title}</strong><small>{finding.file}</small></span></span><span><span className={`severity-pill ${finding.severity.toLowerCase()}`}>{finding.severity}</span></span><span className="muted-cell">{finding.type}</span><span className="repo-cell"><Code2 size={14} />{finding.repo}</span><span className="muted-cell">{finding.age}</span></div>)}</div>{hasLiveProviders && !githubConnected && <div className="empty-state">Azure DevOps repositories are live. Azure security alert ingestion is not configured.</div>}{githubConnected && liveData && filteredFindings.length === 0 && <div className="empty-state">No open GitHub security alerts were returned for this filter.</div>}</section>}
          {section === 'Pull requests' && <section className="panel full-panel"><div className="table-toolbar"><div className="review-summary"><span className="review-dot" /> {pendingReviews} need review <span>·</span> {dashboardPullRequests.length - pendingReviews} decided</div><button className={`outline-button small-outline ${liveDataLoading || azureDataLoading ? 'scan-cancel-button' : ''}`} onClick={() => { if (liveDataLoading || azureDataLoading) { cancelScans(); return } if (githubConnected) void refreshLiveData(); if (azureConnected) void refreshAzureData(); if (!hasLiveProviders) setNotice('Pull request list refreshed.') }}><Activity size={14} /> {liveDataLoading || azureDataLoading ? 'Cancel scan' : 'Scan now'}</button></div><PullRequestTable pullRequests={dashboardPullRequests} onDecision={decidePullRequest} showDescription /></section>}
          <footer className="page-footer"><span><span className={`connection-dot ${hasLiveProviders ? '' : 'disconnected-dot'}`} /> {githubConnected && azureConnected ? `GitHub + Azure live data · GitHub ${relativeTime(liveData?.syncedAt)} · Azure ${relativeTime(azureData?.syncedAt)}` : githubConnected ? `GitHub live data · Last synced ${relativeTime(liveData?.syncedAt)}` : azureConnected ? `Azure DevOps live data · Last synced ${relativeTime(azureData?.syncedAt)}` : `Demo data · Local time ${formatLocalTime(clockNow)}`}</span><span>DevSecOps Copilot <b>v0.1.0</b></span></footer>
        </div>
      </main>
      {accountPanel === 'AI Agent' && <AgentChatDialog initialPrompt={agentInitialPrompt} onClose={() => { setAccountPanel(null); setAgentInitialPrompt('') }} />}
      {githubDialogOpen && <div className="account-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setGithubDialogOpen(false) }}><section className="account-dialog github-connect-dialog" role="dialog" aria-modal="true" aria-labelledby="github-dialog-title"><header><div><span className="panel-kicker">CONNECTED SOURCES</span><h2 id="github-dialog-title">{githubConnected ? 'GitHub connection' : 'Connect GitHub'}</h2></div><button className="icon-button" aria-label="Close GitHub connection dialog" onClick={() => setGithubDialogOpen(false)}><X size={18} /></button></header><div className="github-connection-body">{githubConnected && <div className="github-connected-status"><span className="connection-dot" /><span><strong>Connected as {user}</strong><small>{liveDataLoading ? 'Fetching repositories and pull requests…' : liveData ? `${liveData.totalRepositoryCount} repositories · ${liveData.pullRequests.length} open pull requests` : 'Connection is active'}</small></span><button className="link-button" onClick={() => liveDataLoading ? cancelScans() : void refreshLiveData()}>{liveDataLoading ? 'Cancel scan' : 'Scan now'}</button></div>}<p>Enter a GitHub personal access token to verify your account and load repositories and pull requests into this dashboard.</p><form className="dashboard-pat-form" onSubmit={connectDashboardGitHub}><label htmlFor="dashboard-github-pat">Personal access token</label><input id="dashboard-github-pat" type="password" autoComplete="off" spellCheck={false} required value={dashboardGithubToken} onChange={(event) => setDashboardGithubToken(event.target.value)} placeholder="github_pat_…" /><small>Token is sent to the backend for verification and is not saved in browser storage.</small><small>Repository metadata and pull request read access are needed. Security alert permissions are optional; pull request write access is needed to submit reviews.</small>{dashboardGithubError && <span className="pat-error" role="alert">{dashboardGithubError}</span>}<button className="submit-button" type="submit" disabled={dashboardGithubConnecting}>{dashboardGithubConnecting ? 'Verifying and loading…' : githubConnected ? 'Reconnect GitHub' : 'Verify and connect'} <ArrowRight size={16} /></button></form></div><footer><button className="outline-button" onClick={() => setGithubDialogOpen(false)}>Done</button></footer></section></div>}
      {azureDialogOpen && <div className="account-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setAzureDialogOpen(false) }}><section className="account-dialog github-connect-dialog" role="dialog" aria-modal="true" aria-labelledby="azure-dialog-title"><header><div><span className="panel-kicker">CONNECTED SOURCES</span><h2 id="azure-dialog-title">{azureConnected ? 'Azure DevOps connection' : 'Connect Azure DevOps'}</h2></div><button className="icon-button" aria-label="Close Azure DevOps connection dialog" onClick={() => setAzureDialogOpen(false)}><X size={18} /></button></header><div className="github-connection-body">{azureConnected && <div className="github-connected-status"><span className="connection-dot" /><span><strong>Connected to {azureOrganization}</strong><small>{azureDataLoading ? 'Fetching projects, repositories, and pull requests…' : azureData ? `${azureData.projects.length} projects · ${azureData.totalRepositoryCount} repositories · ${azureData.pullRequests.length} open pull requests` : 'Connection is active'}</small></span><button className="link-button" onClick={() => azureDataLoading ? cancelScans() : void refreshAzureData()}>{azureDataLoading ? 'Cancel scan' : 'Scan now'}</button></div>}<p>Enter your Azure DevOps organization and a personal access token. The token is verified by the backend and is never saved in browser storage.</p><form className="dashboard-pat-form" onSubmit={connectDashboardAzure}><label htmlFor="azure-organization">Organization</label><input id="azure-organization" type="text" autoComplete="organization" required value={dashboardAzureOrganization} onChange={(event) => setDashboardAzureOrganization(event.target.value)} placeholder="your-organization" /><label htmlFor="azure-pat">Personal access token</label><input id="azure-pat" type="password" autoComplete="off" spellCheck={false} required value={dashboardAzureToken} onChange={(event) => setDashboardAzureToken(event.target.value)} placeholder="Paste Azure DevOps PAT" /><small>Grant Code: Read to list projects, repositories, and pull requests. Code: Read & write enables pull-request review votes.</small>{dashboardAzureError && <span className="pat-error" role="alert">{dashboardAzureError}</span>}<button className="submit-button" type="submit" disabled={dashboardAzureConnecting}>{dashboardAzureConnecting ? 'Verifying and loading…' : azureConnected ? 'Reconnect Azure DevOps' : 'Verify and connect'} <ArrowRight size={16} /></button></form>{azureConnected && <button className="azure-disconnect-button" onClick={() => void disconnectAzure()}>Disconnect Azure DevOps</button>}</div><footer><button className="outline-button" onClick={() => setAzureDialogOpen(false)}>Done</button></footer></section></div>}
      {accountPanel && <div className="account-dialog-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setAccountPanel(null) }}><section className="account-dialog" role="dialog" aria-modal="true" aria-labelledby="account-dialog-title"><header><div><span className="panel-kicker">ACCOUNT</span><h2 id="account-dialog-title">{accountPanel}</h2></div><button className="icon-button" aria-label="Close account dialog" onClick={() => setAccountPanel(null)}><X size={18} /></button></header>{accountPanel === 'Profile' ? <div className="profile-details"><div className="profile-hero"><span className="profile-avatar large-avatar">{user.slice(0, 1).toUpperCase()}</span><div><strong>{user}</strong><small>{githubConnected && azureConnected ? 'GitHub and Azure DevOps connected' : githubConnected ? 'GitHub-connected account' : azureConnected ? `Azure DevOps · ${azureOrganization}` : 'DevSecOps Copilot account'}</small></div></div><dl><div><dt>Display name</dt><dd>{user}</dd></div><div><dt>Account type</dt><dd>{githubConnected && azureConnected ? 'GitHub + Azure PATs' : githubConnected ? 'GitHub personal access token' : azureConnected ? 'Azure DevOps personal access token' : 'Username and password'}</dd></div><div><dt>Workspace</dt><dd>Acme Engineering</dd></div><div><dt>Role</dt><dd>Security lead</dd></div><div><dt>Session</dt><dd>Active</dd></div></dl></div> : accountPanel === 'IAM' ? <div className="iam-panel"><div className="iam-toolbar"><strong>Identity &amp; Access Management</strong><button className="link-button" onClick={() => void loadIamUsers()}>{iamLoading ? 'Loading…' : 'Refresh'}</button></div>{iamError && <div className="data-warning" role="alert"><AlertTriangle size={15} />{iamError}</div>}<div className="iam-list">{iamUsers.map((entry) => {
  const draft = iamDrafts[entry.id] ?? { username: entry.username, role: entry.role }
  const isEditing = entry.id in iamDrafts
  return (
    <div className="iam-row" key={entry.id}>
      <div className="iam-user">
        {isEditing ? <input className="iam-input" value={draft.username} onChange={(event) => setIamDrafts((current) => ({ ...current, [entry.id]: { ...draft, username: event.target.value } }))} aria-label={`Edit username for ${entry.username}`} /> : <strong>{entry.username}</strong>}
        <small>{entry.email}</small>
        <span>{entry.groups.length ? entry.groups.join(', ') : 'No groups'}</span>
      </div>
      <div className="iam-actions">
        <label>
          Role
          <select value={draft.role} onChange={(event) => {
            const value = event.target.value as 'reader' | 'admin'
            setIamDrafts((current) => ({
              ...current,
              [entry.id]: { ...(current[entry.id] ?? { username: entry.username, role: entry.role }), role: value },
            }))
          }}>
            <option value="reader">reader</option>
            <option value="admin">admin</option>
          </select>
        </label>
        <div className="iam-inline-actions">
          {isEditing ? (
            <>
              <button className="outline-button small-outline" onClick={() => void saveIamUser(entry)} disabled={Boolean(iamSaving[entry.id])}>{iamSaving[entry.id] ? 'Saving…' : 'Save'}</button>
              <button className="outline-button small-outline" onClick={() => cancelIamEdit(entry.id)}>Cancel</button>
            </>
          ) : (
            <>
              <button className="outline-button small-outline" onClick={() => beginIamEdit(entry)}>Edit details</button>
              <button className="outline-button small-outline" onClick={() => { void resetUserPassword(entry.id).catch(() => undefined) }}>Reset password</button>
              <button className="outline-button small-outline" onClick={() => { void deleteUser(entry.id).catch(() => undefined) }}>Delete</button>
            </>
          )}
        </div>
      </div>
    </div>
  )
})}</div>{!iamLoading && iamUsers.length === 0 && <div className="empty-state">No users found.</div>}</div> : accountPanel === 'AI Agent' ? <div className="agent-panel"><div className="agent-header"><div><span className="panel-kicker">AI AGENT</span><strong>Deployment workflow generator</strong><a className="outline-button small-outline" href="https://copilotstudio.preview.microsoft.com/environments/21b3e4d4-ecd6-ee94-9c57-01e57edbb010/agents/e0904bdb-8c90-4378-93f0-c5083e97e110?shareRef=8af792c4fd5647c3bfa7005410c1i75p" target="_blank" rel="noopener noreferrer">Open in Copilot Studio <ArrowUpRight size={14} /></a></div></div>
<div className="azure-resource-connection">
  <div className="azure-resource-toolbar">
    <div><strong>{azureResourceManagerConnected ? azureSubscriptionName : 'Azure subscription'}</strong><small>{azureResourceManagerConnected ? `${azureResourceInventory?.resources.length ?? 0} live resources` : 'Connect a service principal to load live resources'}</small></div>
    {azureResourceManagerConnected && <div className="agent-actions"><button className="outline-button small-outline" type="button" onClick={() => void refreshAzureResourceInventory()} disabled={azureResourceLoading}>{azureResourceLoading ? 'Refreshing…' : 'Refresh resources'}</button><button className="outline-button small-outline" type="button" onClick={() => { void disconnectAzureSubscription().catch((error) => setAzureResourceError(error instanceof Error ? error.message : 'Could not disconnect Azure.')) }}>Disconnect</button></div>}
  </div>
  {azureResourceError && <div className="data-warning" role="alert"><AlertTriangle size={15} />{azureResourceError}</div>}
  {azureResourceManagerConnected && azureResourceInventory && <div className="azure-resource-list" aria-label="Azure subscription resources">
    <div className="azure-resource-list-heading"><strong>Live inventory</strong><span>Updated {relativeTime(azureResourceInventory.syncedAt)}</span></div>
    {azureResourceInventory.resources.length ? azureResourceInventory.resources.map((resource) => <div className="azure-resource-row" key={resource.id}>
      <span><strong>{resource.name}</strong><small>{resource.type}</small></span><span><strong>{resource.resourceGroup || 'No resource group'}</strong><small>{resource.location || 'Location unavailable'}</small></span>
    </div>) : <div className="azure-resource-empty">No resources found in this subscription.</div>}
  </div>}
  {!azureResourceManagerConnected && <form className="azure-resource-form" onSubmit={(event) => void connectAzureSubscription(event)}>
    <label><span>Tenant ID</span><input required value={azureCredentials.tenantId} onChange={(event) => setAzureCredentials((current) => ({ ...current, tenantId: event.target.value }))} autoComplete="off" /></label>
    <label><span>Client ID</span><input required value={azureCredentials.clientId} onChange={(event) => setAzureCredentials((current) => ({ ...current, clientId: event.target.value }))} autoComplete="off" /></label>
    <label><span>Subscription ID</span><input required value={azureCredentials.subscriptionId} onChange={(event) => setAzureCredentials((current) => ({ ...current, subscriptionId: event.target.value }))} autoComplete="off" /></label>
    <label><span>Client secret</span><input required type="password" value={azureCredentials.clientSecret} onChange={(event) => setAzureCredentials((current) => ({ ...current, clientSecret: event.target.value }))} autoComplete="new-password" /><small>Enter the secret VALUE shown when created, not the secret ID.</small></label>
    <button className="submit-button" type="submit" disabled={azureResourceConnecting}>{azureResourceConnecting ? 'Connecting…' : 'Connect Azure subscription'}</button>
  </form>}
</div>
<div className="agent-form">
  <label><span>Pipeline type</span><div className="agent-selector"><button type="button" className={agentProvider === 'GitHub Actions' ? 'active' : ''} onClick={() => setAgentProvider('GitHub Actions')}>GitHub Actions</button><button type="button" className={agentProvider === 'Azure DevOps' ? 'active' : ''} onClick={() => setAgentProvider('Azure DevOps')}>Azure DevOps</button></div></label>
  <label><span>Azure subscription</span><select value={agentConfig.azureSubscription} onChange={(event) => setAgentConfig((current) => ({ ...current, azureSubscription: event.target.value }))}>{azureDeploymentSubscriptions.map((subscription) => <option key={subscription.id} value={subscription.id}>{subscription.name}</option>)}</select></label>
  <label><span>Resource group</span><select value={agentConfig.resourceGroup} disabled={azureResourceManagerConnected && azureDeploymentResourceGroups.length === 0} onChange={(event) => setAgentConfig((current) => ({ ...current, resourceGroup: event.target.value }))}>{azureDeploymentResourceGroups.length ? azureDeploymentResourceGroups.map((group) => <option key={group} value={group}>{group}{!azureResourceManagerConnected ? ' (demo)' : ''}</option>) : <option value="">No resource groups found</option>}</select></label>
  <label><span>Deployment service</span><select value={agentConfig.deploymentServiceType} onChange={(event) => {
  const deploymentServiceType = event.target.value
  const nextServiceName = azureServiceNamesByType[deploymentServiceType]?.[0] ?? agentConfig.serviceName
  const selectedResource = azureResourceInventory?.resources.find((resource) => resource.name === nextServiceName)
  setAgentConfig((current) => ({ ...current, deploymentServiceType, serviceName: nextServiceName, ...(selectedResource?.resourceGroup ? { resourceGroup: selectedResource.resourceGroup } : {}) }))
}}>{Object.keys(azureServiceNamesByType).map((serviceType) => <option key={serviceType} value={serviceType}>{serviceType}{!azureResourceManagerConnected ? ' (demo)' : ''}</option>)}</select></label>
  <label><span>Service name</span><select value={azureServiceNamesByType[agentConfig.deploymentServiceType]?.includes(agentConfig.serviceName) ? agentConfig.serviceName : ''} disabled={azureResourceManagerConnected && !azureServiceNamesByType[agentConfig.deploymentServiceType]?.length} onChange={(event) => {
  const selectedResource = azureResourceInventory?.resources.find((resource) => resource.name === event.target.value)
  setAgentConfig((current) => ({ ...current, serviceName: event.target.value, ...(selectedResource?.resourceGroup ? { resourceGroup: selectedResource.resourceGroup } : {}) }))
}}>{azureServiceNamesByType[agentConfig.deploymentServiceType]?.length ? azureServiceNamesByType[agentConfig.deploymentServiceType].map((serviceName) => <option key={serviceName} value={serviceName}>{serviceName}{!azureResourceManagerConnected ? ' (demo)' : ''}</option>) : <option value="">No matching Azure service found</option>}</select></label>
  <label><span>Project name</span><input value={agentConfig.projectName} onChange={(event) => setAgentConfig((current) => ({ ...current, projectName: event.target.value }))} /></label>
  <label><span>Environment</span><select value={agentConfig.environment} onChange={(event) => setAgentConfig((current) => ({ ...current, environment: event.target.value }))}><option>All environments</option><option>Development</option><option>Staging</option><option>Production</option></select></label>
  <label><span>Container image</span><input value={agentConfig.imageName} onChange={(event) => setAgentConfig((current) => ({ ...current, imageName: event.target.value }))} /></label>
  <label><span>Build command</span><input value={agentConfig.buildCommand} onChange={(event) => setAgentConfig((current) => ({ ...current, buildCommand: event.target.value }))} /></label>
  <label><span>Deploy command</span><input value={agentConfig.deployCommand} onChange={(event) => setAgentConfig((current) => ({ ...current, deployCommand: event.target.value }))} /></label>
  <div className="agent-actions"><button className="submit-button" type="button" onClick={buildDeploymentPipeline}>Generate pipeline</button><button className="outline-button small-outline" type="button" onClick={async () => { if (!generatedPipeline) return; try { await navigator.clipboard.writeText(generatedPipeline); setNotice('Deployment YAML copied to clipboard.'); addNotification('Deployment YAML copied', 'The generated pipeline has been copied to your clipboard.'); } catch { setNotice('Clipboard access is unavailable. Copy the YAML from the editor below.'); } }}>Copy YAML</button></div></div>{generatedPipeline && <div className="agent-output"><label><span>Generated YAML</span><textarea readOnly value={generatedPipeline} /></label></div>}</div> : <div className="settings-list"><label className="setting-row"><span><strong>Auto-sync connected sources</strong><small>Refresh GitHub and Azure DevOps data every 5 minutes.</small></span><input type="checkbox" checked={autoSync} onChange={(event) => updateAutoSync(event.target.checked)} /></label><label className="setting-row"><span><strong>Compact repository rows</strong><small>Reduce row height in repository tables.</small></span><input type="checkbox" checked={compactRows} onChange={(event) => updateCompactRows(event.target.checked)} /></label><div className="settings-note"><LockKeyhole size={15} /> Preferences are saved in this browser.</div></div>}<footer><button className="outline-button" onClick={() => setAccountPanel(null)}>Done</button></footer></section></div>}
    </div>
  )
}

function RepositoryTable({ rows }: { rows: typeof repositories }) {
  return <div className="data-table"><div className="table-head repository-table-row"><span>REPOSITORY</span><span>SOURCE</span><span>LANGUAGE</span><span>FINDINGS</span><span>QUALITY</span><span>LAST SCAN</span></div>{rows.map((repo) => <div className="table-row repository-table-row" key={repo.name}><span className="repo-name"><span className="repo-avatar">{repo.name.slice(0, 1).toUpperCase()}</span><span><strong>{repo.name}</strong><small>{repo.org}/{repo.branch}</small></span></span><span className="provider-cell">{repo.provider === 'GitHub' ? <GitBranch size={15} /> : <Cloud size={16} />}{repo.provider}</span><span className="muted-cell">{repo.language}</span><span><span className={`finding-count ${repo.findings > 8 ? 'count-high' : ''}`}>{repo.findings}</span></span><span><span className="quality-grade">{repo.quality}</span></span><span className="muted-cell scan-time"><span className="connection-dot" />{repo.updated}</span></div>)}</div>
}

function PullRequestTable({ pullRequests, onDecision, showDescription = false }: { pullRequests: PullRequestRow[]; onDecision: (id: number, decision: 'Approved' | 'Changes requested', repository?: string, pullNumber?: number, provider?: PullRequestRow['provider'], projectId?: string, repositoryId?: string) => void; showDescription?: boolean }) {
  return <div className="pr-list">{pullRequests.map((pullRequest) => {
    const checkClass = pullRequest.checks.includes('failed') ? 'checks-warning' : pullRequest.checks.includes('passed') ? 'checks-good' : 'checks-neutral'
    return <article className="pr-row" key={`${pullRequest.provider || 'demo'}-${pullRequest.repo}-${pullRequest.id}`}>
      <div className="pr-avatar">{pullRequest.initials}</div>
      <div className="pr-main">
        <div className="pr-title-line"><strong>{pullRequest.url ? <a className="pr-title-link" href={pullRequest.url} target="_blank" rel="noreferrer">{pullRequest.title}</a> : pullRequest.title}</strong><span className="pr-number">#{pullRequest.pullNumber || pullRequest.id}</span></div>
        <div className="pr-meta"><span className="pr-repo"><Code2 size={13} />{pullRequest.repo}</span><span className="meta-separator">·</span><span className="branch-label"><GitBranch size={13} />{pullRequest.branch}</span><span className="meta-separator">·</span><span>by {pullRequest.author}</span><span className="meta-separator">·</span><span>{pullRequest.time}</span></div>
        {showDescription && <div className="pr-checks"><span className={checkClass}>{pullRequest.checks}</span><span className={`pr-state ${pullRequest.state.toLowerCase().replaceAll(' ', '-')}`}>{pullRequest.state}</span></div>}
      </div>
      <div className="pr-actions"><span className={checkClass}>{pullRequest.checks}</span>{pullRequest.state === 'Needs review' ? <><button className="approve-button" onClick={() => onDecision(pullRequest.id, 'Approved', pullRequest.repo, pullRequest.pullNumber, pullRequest.provider, pullRequest.projectId, pullRequest.repositoryId)} title="Approve pull request"><Check size={14} /> Approve</button><button className="decline-button" onClick={() => onDecision(pullRequest.id, 'Changes requested', pullRequest.repo, pullRequest.pullNumber, pullRequest.provider, pullRequest.projectId, pullRequest.repositoryId)} title="Request changes"><XCircle size={14} /></button></> : <span className={`pr-state ${pullRequest.state.toLowerCase().replaceAll(' ', '-')}`}>{pullRequest.state === 'Approved' ? <Check size={13} /> : <XCircle size={13} />}{pullRequest.state}</span>}</div>
    </article>
  })}</div>
}

export default App
