import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react'
import {
  Activity, ArrowUpRight, BadgeCheck, Bell, Check, CheckCircle2, ChevronDown,
  ChevronLeft, ChevronRight, CircleHelp, Clock3, FileText, Fingerprint, Gauge,
  GitBranch, KeyRound, LogOut, Menu, Copy, Plus, RefreshCw, Search, ShieldCheck,
  Share2, WalletCards, X,
} from 'lucide-react'
import './App.css'
import './Assurance.css'
import './Capabilities.css'
import './Polish.css'
import LandingPage from './LandingPage'

type Role = 'agent' | 'approver' | 'admin'
type Principal = { id: string; tenant_id: string; name: string; role: Role }
type Operation = {
  id: string; state: string; effect_digest: string; invoice_id: string; invoice_version: number
  action: string; reverses_operation_id?: string | null
  vendor_id: string; vendor_version: number; destination: string; amount_minor: number; currency: string
  principal_id: string; principal_name?: string | null; vendor_name?: string | null; decision_note?: string | null
  created_at: string; decided_at?: string | null; committed_at?: string | null
}
type Invoice = { id: string; vendor_id: string; vendor_name: string; amount_minor: number; currency: string; version: number; settled: boolean; reversed?: boolean; original_payment_operation_id?: string | null }
type Vendor = { id: string; name: string; destination: string; version: number; active: boolean }
type FinanceAccountView = { id: string; code: string; name: string; account_type: string; normal_side: string; currency: string; balance_minor: number }
type JournalEntryView = { id: string; operation_id: string | null; invoice_id?: string | null; entry_kind: string; currency: string; debit_minor: number; credit_minor: number; balanced: boolean; created_at: string; postings: { id: string; account_code: string; account_name: string; side: string; amount_minor: number; currency: string }[] }
type Overview = {
  tenant_id: string; invoice_count: number; pending_approvals: number; committed_operations: number
  budget: { limit_minor: number; spent_minor: number; currency: string; version: number } | null
  recent_operations: Operation[]
}
type IntegrationProfile = { description: string; atomicity: string; remote_side_effects: boolean | null }
type IntegrationCatalog = {
  nlip_endpoint: string; request_format: string; profiles: Record<string, IntegrationProfile>
  operations: { operation: string; profile: string; guarantees: string[]; limitations: string[] }[]
}
type Capability = {
  id: string; parent_id: string | null; issuer_id: string; subject_id: string; actions: string[]
  resources: string[]; budget_unit: 'USD_MINOR' | 'DOCUMENT_READ'; limit_minor: number; spent_minor: number; delegated_minor: number
  available_minor: number; expires_at: string; revoked_at: string | null; key_id: string
  signature: string
}
type AgentIdentity = { id: string; name: string; role: string }
type SignedReceipt = { id: string; operation_id: string; key_id: string; claims: string; signature: string }
type ProtectedDocumentView = { id: string; title: string; classification: string; version: number; capability_id?: string; available_releases?: number; owner_id?: string; team_id?: string | null; can_release?: boolean; can_share?: boolean; share_capability_id?: string; projection_fields?: string[] }
type DocumentTeamView = { id: string; name: string; owner_id: string; active: boolean; members: { principal_id: string; name: string; role: string }[] }
type DocumentVersionView = { id: string; document_id: string; version: number; title: string; classification: string; content_digest: string; created_by: string; created_at: string }
type Disclosure = { id: string; title: string; classification: string; document_version: number; projection: Record<string, unknown>; receipt: { id: string; key_id: string; claims: string; signature: string } }
type DocumentShareView = { id: string; state: string; principal_id: string; recipient_id: string; document_id: string; document_version: number; content_digest: string; projection_fields: string[]; capability_id: string; effect_digest: string; read_limit: number; read_count: number; expires_at: string; committed_at?: string | null; revoked_at?: string | null; receipt?: { key_id: string; claims: string; signature: string } | null }
type SharedReadView = { share_id: string; id: string; title: string; classification: string; document_version: number; projection: Record<string, unknown>; share_receipt: { key_id: string; claims: string; signature: string }; receipt: { id: string; key_id: string; claims: string; signature: string } }
type AuditEventView = { id: string; tenant_id: string; sequence: number; actor_id: string | null; event_type: string; object_ref: string; payload: Record<string, unknown>; occurred_at: string; previous_digest: string; event_digest: string }
type AuditCheckpointView = { id: string; tenant_id: string; sequence: number; event_digest: string; previous_checkpoint_digest: string | null; key_id: string; claims: string; signature: string }
type AuditBundle = { events: AuditEventView[]; checkpoint: AuditCheckpointView; checkpoints: AuditCheckpointView[]; verification_key: { algorithm: string; key_id: string; public_key: string }; verification_keys: { algorithm: string; key_id: string; public_key: string }[] }
type AuditStatus = { head_sequence: number; head_digest: string | null; checkpoint_sequence: number; uncheckpointed_events: number }
type View = 'Overview' | 'Approvals' | 'Finance' | 'Operations' | 'Documents' | 'Evidence' | 'Identity' | 'Integrations' | 'Capabilities'
type RuntimeStatus = 'checking' | 'ready' | 'unavailable'
type DemoPersona = { token: string; principal: Principal }

const money = (minor: number, currency = 'USD') => new Intl.NumberFormat('en-US', { style: 'currency', currency }).format(minor / 100)
const API_BASE_URL = (import.meta.env.VITE_SECURA_API_BASE_URL ?? '').trim().replace(/\/+$/, '')
const apiUrl = (path: string) => `${API_BASE_URL}${path}`
const parseMoneyMinor = (value: string) => {
  const match = /^(0|[1-9]\d*)(?:\.(\d{1,2}))?$/.exec(value.trim())
  if (!match) return null
  const amount = BigInt(match[1]) * 100n + BigInt((match[2] ?? '').padEnd(2, '0') || '0')
  return amount > 0n && amount <= 9_000_000_000_000_000n ? Number(amount) : null
}
const stamp = (value?: string | null) => value ? new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }).format(new Date(value)) : '—'
const shortId = (value: string) => value.length > 16 ? `${value.slice(0, 8)}…${value.slice(-5)}` : value

function useCurrentTime(refreshMs: number) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), refreshMs)
    return () => window.clearInterval(timer)
  }, [refreshMs])
  return now
}

function scheduleEffectTask(task: () => void) {
  let active = true
  queueMicrotask(() => { if (active) task() })
  return () => { active = false }
}

async function request<T>(path: string, token: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(apiUrl(path), { ...init, headers: { ...(init.body ? { 'Content-Type': 'application/json' } : {}), Authorization: `Bearer ${token}`, ...init.headers } })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) {
    const detail = typeof body.detail === 'object' ? body.detail.message ?? body.detail.code : body.detail
    throw new Error(detail ?? body.message ?? `Request failed (${response.status})`)
  }
  return body as T
}

function App() {
  const [showLanding, setShowLanding] = useState(true)
  const [token, setToken] = useState('')
  const [principal, setPrincipal] = useState<Principal | null>(null)
  const [view, setView] = useState<View>('Approvals')
  const [loginValue, setLoginValue] = useState('')
  const [loginError, setLoginError] = useState('')
  const [loginBusy, setLoginBusy] = useState(false)
  const [demoBusy, setDemoBusy] = useState(false)
  const [demoError, setDemoError] = useState('')
  const [demoSession, setDemoSession] = useState(false)
  const [demoExpiresAt, setDemoExpiresAt] = useState('')
  const [demoPersonas, setDemoPersonas] = useState<Partial<Record<Role, DemoPersona>>>({})
  const [compactNav, setCompactNav] = useState(false)
  const [mobileMenu, setMobileMenu] = useState(false)
  const [refreshKey, setRefreshKey] = useState(0)
  const [notice, setNotice] = useState('')
  const [query, setQuery] = useState('')
  const [runtimeStatus, setRuntimeStatus] = useState<RuntimeStatus>('checking')
  const [activityOpen, setActivityOpen] = useState(false)
  const [helpOpen, setHelpOpen] = useState(false)

  const signIn = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const candidate = loginValue.trim()
    if (!candidate) return
    setLoginBusy(true); setLoginError('')
    try {
      const who = await request<Principal>('/api/v1/identity', candidate)
      setPrincipal(who); setToken(candidate); setDemoSession(false); setDemoExpiresAt(''); setDemoPersonas({}); setRuntimeStatus('checking'); setLoginValue(''); setView(who.role === 'agent' ? 'Finance' : 'Approvals')
    } catch (error) { setLoginError(error instanceof Error ? error.message : 'Could not verify this identity.') }
    finally { setLoginBusy(false) }
  }
  const launchDemo = async () => {
    setDemoBusy(true); setDemoError('')
    try {
      const response = await fetch(apiUrl('/api/v1/demo/session'), { method: 'POST', cache: 'no-store' })
      const body = await response.json().catch(() => ({}))
      if (!response.ok) {
        const detail = typeof body.detail === 'object' ? body.detail.message ?? body.detail.code : body.detail
        throw new Error(detail ?? body.message ?? `Demo could not start (${response.status})`)
      }
      const personas = Object.fromEntries((body.sessions ?? []).map((item: DemoPersona) => [item.principal.role, item])) as Partial<Record<Role, DemoPersona>>
      if (body.demo !== true || body.data_mode !== 'synthetic' || !personas.agent || !personas.approver) {
        throw new Error('The server returned an invalid demo session.')
      }
      setDemoPersonas(personas); setPrincipal(personas.approver.principal); setToken(personas.approver.token); setDemoSession(true); setDemoExpiresAt(body.expires_at)
      setRuntimeStatus('checking'); setLoginValue(''); setView('Approvals'); setShowLanding(false)
    } catch (error) {
      setDemoError(error instanceof Error ? error.message : 'Could not start the secure demo. Please try again.')
    } finally { setDemoBusy(false) }
  }
  const signOut = () => {
    if (demoSession) {
      for (const persona of Object.values(demoPersonas)) {
        if (persona) void fetch(apiUrl('/api/v1/demo/session'), { method: 'DELETE', headers: { Authorization: `Bearer ${persona.token}` }, keepalive: true }).catch(() => undefined)
      }
    }
    setPrincipal(null); setToken(''); setDemoSession(false); setDemoExpiresAt(''); setDemoPersonas({}); setNotice(''); setRuntimeStatus('checking'); setShowLanding(true)
  }
  const switchDemoPersona = () => {
    if (!principal) return
    const role: Role = principal.role === 'agent' ? 'approver' : 'agent'
    const next = demoPersonas[role]
    if (!next) return
    setPrincipal(next.principal); setToken(next.token); setView(role === 'agent' ? 'Finance' : 'Approvals')
    setActivityOpen(false); setHelpOpen(false); setMobileMenu(false)
  }
  const refresh = useCallback(() => { setRefreshKey((value) => value + 1); setRuntimeStatus('checking') }, [])
  const flash = useCallback((message: string) => { setNotice(message); window.setTimeout(() => setNotice(''), 4500) }, [])

  useEffect(() => {
    let active = true
    const check = async () => {
      try {
        const response = await fetch(apiUrl('/ready'))
        const body = await response.json().catch(() => ({}))
        if (!response.ok || body.ok !== true || body.database !== 'ready') throw new Error('Runtime is not ready')
        if (active) setRuntimeStatus('ready')
      } catch {
        if (active) setRuntimeStatus('unavailable')
      }
    }
    void check()
    const timer = window.setInterval(() => void check(), 15000)
    return () => { active = false; window.clearInterval(timer) }
  }, [principal, refreshKey])

  if (!principal) return showLanding
    ? <LandingPage onSignIn={() => setShowLanding(false)} onLaunchDemo={launchDemo} demoBusy={demoBusy} demoError={demoError} />
    : <SignIn value={loginValue} setValue={setLoginValue} error={loginError} busy={loginBusy} onSubmit={signIn} onBack={() => setShowLanding(true)} />

  return <div className={`app-shell ${compactNav ? 'nav-compact' : ''}`}>
    <aside id="secura-primary-navigation" className={`sidebar ${mobileMenu ? 'mobile-open' : ''}`} aria-label="Main navigation">
      <div className="brand"><ShieldCheck size={24} strokeWidth={2.2} /><span>SECURA</span><button className="mobile-close" onClick={() => setMobileMenu(false)} aria-label="Close menu"><X size={19} /></button></div>
      <div className="workspace-switch"><span className="workspace-glyph">{principal.tenant_id.slice(0, 1).toUpperCase()}</span><span className="workspace-label"><strong>{principal.tenant_id}</strong><small>Local workspace</small></span><ChevronDown size={15} /></div>
      <div className="side-caption">WORKSPACE</div>
      <nav className="nav-list" aria-label="Workspace">
        <NavItem icon={<Gauge />} label="Overview" active={view === 'Overview'} compact={compactNav} onClick={() => { setView('Overview'); setMobileMenu(false) }} />
        <NavItem icon={<CheckCircle2 />} label="Approvals" active={view === 'Approvals'} compact={compactNav} onClick={() => { setView('Approvals'); setMobileMenu(false) }} />
        <NavItem icon={<WalletCards />} label="Finance" active={view === 'Finance'} compact={compactNav} onClick={() => { setView('Finance'); setMobileMenu(false) }} />
        <NavItem icon={<Activity />} label="Operations" active={view === 'Operations'} compact={compactNav} onClick={() => { setView('Operations'); setMobileMenu(false) }} />
        <NavItem icon={<FileText />} label="Documents" active={view === 'Documents'} compact={compactNav} onClick={() => { setView('Documents'); setMobileMenu(false) }} />
      </nav>
      <div className="side-caption side-caption-lower">SECURITY</div>
      <div className="nav-list">
        <NavItem icon={<Fingerprint />} label="Identity" active={view === 'Identity'} compact={compactNav} onClick={() => { setView('Identity'); setMobileMenu(false) }} />
        <NavItem icon={<GitBranch />} label="Capabilities" active={view === 'Capabilities'} compact={compactNav} onClick={() => { setView('Capabilities'); setMobileMenu(false) }} />
        <NavItem icon={<KeyRound />} label="Integrations" active={view === 'Integrations'} compact={compactNav} onClick={() => { setView('Integrations'); setMobileMenu(false) }} />
        {principal.role === 'admin' && <NavItem icon={<BadgeCheck />} label="Evidence" active={view === 'Evidence'} compact={compactNav} onClick={() => { setView('Evidence'); setMobileMenu(false) }} />}
      </div>
      <div className="sidebar-bottom">
        <button className="collapse-control" onClick={() => setCompactNav((value) => !value)} aria-label={compactNav ? 'Expand sidebar' : 'Collapse sidebar'}><ChevronLeft className={compactNav ? 'rotate-icon' : ''} size={17} /><span>Collapse sidebar</span></button>
        <div className="profile-row"><div className="avatar">{principal.name.split(' ').map((part) => part[0]).slice(0, 2).join('').toUpperCase()}</div><div className="profile-copy"><strong>{principal.name}</strong><small>{principal.role}</small></div><button className="icon-button signout" aria-label="Sign out" onClick={signOut}><LogOut size={17} /></button></div>
      </div>
    </aside>
    {mobileMenu && <button className="mobile-backdrop" aria-label="Close menu" onClick={() => setMobileMenu(false)} />}
    <main className="main-area">
      <header className="topbar"><div className="topbar-leading"><button className="mobile-menu-button" onClick={() => setMobileMenu((open) => !open)} aria-label={mobileMenu ? 'Close menu' : 'Open menu'} aria-expanded={mobileMenu} aria-controls="secura-primary-navigation"><Menu size={20} /></button><div className="breadcrumbs"><span>Workspace</span><ChevronRight size={14} /><strong>{view}</strong></div></div>
        <div className="topbar-actions">{demoSession && <><span className="demo-session-badge" title={`Synthetic demo session; expires ${new Date(demoExpiresAt).toLocaleString()}`}>DEMO · SYNTHETIC</span><button className="demo-persona-switch" onClick={switchDemoPersona}>Try {principal.role === 'agent' ? 'approver' : 'agent'} view</button></>}<div className={`environment runtime-${runtimeStatus}`} title="Live check of the API and database readiness endpoint"><span className="environment-dot" />{runtimeStatus === 'checking' ? 'Checking runtime' : runtimeStatus === 'ready' ? 'Runtime ready' : 'Runtime unavailable'}</div><button className="icon-button notification-button" onClick={() => { setActivityOpen((open) => !open); setHelpOpen(false) }} aria-label="Recent activity and approvals" aria-expanded={activityOpen} aria-controls="secura-activity-panel"><Bell size={18} /></button><button className="icon-button help-button" onClick={() => { setHelpOpen(true); setActivityOpen(false) }} aria-label="Open workspace guide"><CircleHelp size={18} /></button></div>
        {activityOpen && <ActivityPanel token={token} role={principal.role} onClose={() => setActivityOpen(false)} onNavigate={(next) => { setView(next); setActivityOpen(false) }} />}
      </header>
      <div className="page-content">
        {view === 'Approvals' && <ApprovalsPage token={token} role={principal.role} refreshKey={refreshKey} query={query} onQuery={setQuery} onRefresh={refresh} onAction={flash} />}
        {view === 'Overview' && <OverviewPage token={token} refreshKey={refreshKey} runtimeStatus={runtimeStatus} onNavigate={setView} />}
        {view === 'Finance' && <FinancePage token={token} role={principal.role} refreshKey={refreshKey} onAction={flash} onRefresh={refresh} />}
        {view === 'Operations' && <OperationsPage token={token} role={principal.role} refreshKey={refreshKey} onAction={flash} onRefresh={refresh} />}
        {view === 'Documents' && <DocumentsPage token={token} principal={principal} refreshKey={refreshKey} onAction={flash} onRefresh={refresh} />}
        {view === 'Evidence' && <EvidencePage token={token} role={principal.role} refreshKey={refreshKey} onAction={flash} />}
        {view === 'Identity' && <IdentityPage principal={principal} />}
        {view === 'Capabilities' && <CapabilitiesPage principal={principal} token={token} refreshKey={refreshKey} onAction={flash} />}
        {view === 'Integrations' && <IntegrationsPage token={token} refreshKey={refreshKey} />}
      </div>
    <footer className="page-footer"><span>Secura protected-resource runtime</span><span className={`footer-runtime runtime-${runtimeStatus}`}><span className="footer-dot" />{runtimeStatus === 'checking' ? 'Checking API and database' : runtimeStatus === 'ready' ? 'API and database connected' : 'Runtime unavailable'}</span><button onClick={refresh}><RefreshCw size={13} /> Refresh data</button></footer>
    </main>
    {helpOpen && <HelpPanel role={principal.role} onClose={() => setHelpOpen(false)} onNavigate={(next) => { setView(next); setHelpOpen(false) }} />}
    {notice && <div className="toast" role="status"><BadgeCheck size={17} />{notice}<button onClick={() => setNotice('')} aria-label="Dismiss"><X size={15} /></button></div>}
  </div>
}

function SignIn({ value, setValue, error, busy, onSubmit, onBack }: { value: string; setValue: (value: string) => void; error: string; busy: boolean; onSubmit: (event: FormEvent<HTMLFormElement>) => void; onBack: () => void }) {
  return <main className="sign-in-shell"><button className="sign-in-brand" onClick={onBack} aria-label="Back to Secura home"><ShieldCheck size={25} /><span>SECURA</span></button><section className="sign-in-panel">
    <div className="sign-in-mark"><Fingerprint size={22} /></div><h1>Sign in with a token</h1><p>For agent, approver, and administrator identities. For a quick walkthrough, use the interactive demo from the home page.</p>
    <form onSubmit={onSubmit}><label htmlFor="token">Bearer token</label><input id="token" value={value} onChange={(event) => setValue(event.target.value)} type="password" autoComplete="off" placeholder="Paste a Secura identity token" required />
      {error && <div className="form-error" role="alert">{error}</div>}<button className="primary-button sign-in-button" disabled={busy}>{busy ? 'Verifying…' : 'Continue'}<ArrowUpRight size={16} /></button></form>
    <div className="sign-in-note"><KeyRound size={15} /><span>Tokens stay in memory for this tab and clear when you sign out.</span></div>
  </section><div className="sign-in-foot"><span>Local development preview</span><span>Protected actions are synthetic</span></div></main>
}

function ActivityPanel({ token, role, onClose, onNavigate }: { token: string; role: Role; onClose: () => void; onNavigate: (view: View) => void }) {
  const [pending, setPending] = useState<Operation[]>([])
  const [recent, setRecent] = useState<Operation[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  useEffect(() => {
    let active = true
    Promise.all([
      role === 'agent' ? Promise.resolve([] as Operation[]) : request<Operation[]>('/api/v1/approvals/pending', token),
      request<Operation[]>('/api/v1/operations?limit=8', token),
    ]).then(([pendingRows, recentRows]) => {
      if (active) { setPending(pendingRows); setRecent(recentRows); setError('') }
    }).catch((problem) => {
      if (active) setError(problem instanceof Error ? problem.message : 'Could not load recent activity.')
    }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [role, token])
  useEffect(() => {
    const closeOnEscape = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose() }
    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [onClose])
  const pendingIds = new Set(pending.map((item) => item.id))
  const activity = [
    ...pending.map((item) => ({ item, destination: 'Approvals' as View, label: 'Needs review' })),
    ...recent.filter((item) => !pendingIds.has(item.id)).map((item) => ({ item, destination: 'Operations' as View, label: humanize(item.state) })),
  ].slice(0, 8)
  return <section id="secura-activity-panel" className="activity-popover" aria-label="Recent activity" aria-live="polite">
    <div className="popover-heading"><div><strong>Workspace activity</strong><span>{pending.length ? `${pending.length} awaiting review` : 'Latest persisted operations'}</span></div><button className="icon-button" onClick={onClose} aria-label="Close activity"><X size={16} /></button></div>
    {loading ? <LoadingRows /> : error ? <div className="popover-error" role="alert">{error}</div> : activity.length ? <div className="activity-list">{activity.map(({ item, destination, label }) => <button key={item.id} className="activity-item" onClick={() => onNavigate(destination)}><span className={`activity-marker ${destination === 'Approvals' ? 'attention' : ''}`}><Activity size={15} /></span><span className="activity-copy"><strong>{item.vendor_name ?? item.vendor_id}</strong><small>{item.invoice_id} · {money(item.amount_minor, item.currency)} · {stamp(item.committed_at ?? item.decided_at ?? item.created_at)}</small></span><span className="activity-state">{label}</span></button>)}</div> : <div className="activity-empty"><CheckCircle2 size={19} /><strong>Nothing needs attention</strong><span>New operations will appear here after they are recorded.</span></div>}
    <button className="popover-footer" onClick={() => onNavigate(pending.length ? 'Approvals' : 'Operations')}>{pending.length ? 'Open approval inbox' : 'Open operation history'}<ArrowUpRight size={14} /></button>
  </section>
}

function HelpPanel({ role, onClose, onNavigate }: { role: Role; onClose: () => void; onNavigate: (view: View) => void }) {
  useEffect(() => {
    const closeOnEscape = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose() }
    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [onClose])
  const destinations: { view: View; title: string; detail: string }[] = [
    { view: 'Finance', title: 'Finance workspace', detail: 'Create synthetic invoices and prepare an agent payment request.' },
    { view: 'Capabilities', title: 'Capabilities', detail: 'Inspect signed authority, scope, expiry, and remaining budget.' },
    { view: 'Documents', title: 'Protected documents', detail: 'Publish versions, manage recipient shares, and inspect permitted projections.' },
    ...(role !== 'agent' ? [{ view: 'Approvals' as View, title: 'Approval inbox', detail: 'Review the exact amount, destination, and resource versions before deciding.' }] : []),
    ...(role === 'admin' ? [{ view: 'Evidence' as View, title: 'Evidence', detail: 'Create checkpoints and export audit records for independent verification.' }] : []),
  ]
  return <div className="help-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}><section className="help-dialog" role="dialog" aria-modal="true" aria-labelledby="help-title">
    <div className="help-dialog-heading"><div><span className="eyebrow">SECURA WORKSPACE</span><h2 id="help-title">What would you like to do?</h2><p>Choose a workspace to continue. Protected effects are checked again against current authority and resource state when committed.</p></div><button className="icon-button" autoFocus onClick={onClose} aria-label="Close workspace guide"><X size={18} /></button></div>
    <div className="help-destinations">{destinations.map((item) => <button key={item.view} onClick={() => onNavigate(item.view)}><span><strong>{item.title}</strong><small>{item.detail}</small></span><ArrowUpRight size={16} /></button>)}</div>
    <div className="help-boundary"><ShieldCheck size={16} /><span>Demo funds, messages, and documents are local synthetic data. Do not paste real credentials into this development preview.</span></div>
  </section></div>
}

function NavItem({ icon, label, active = false, compact, onClick }: { icon: ReactNode; label: string; active?: boolean; compact: boolean; onClick: () => void }) {
  return <button className={`nav-item ${active ? 'active' : ''}`} onClick={onClick} title={compact ? label : undefined} aria-current={active ? 'page' : undefined}><span className="nav-icon">{icon}</span><span className="nav-label">{label}</span></button>
}
function PageHeading({ title, description, action }: { title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading"><div><h1>{title}</h1><p>{description}</p></div>{action && <div className="heading-action">{action}</div>}</div>
}

function ApprovalsPage({ token, role, refreshKey, query, onQuery, onRefresh, onAction }: { token: string; role: Role; refreshKey: number; query: string; onQuery: (value: string) => void; onRefresh: () => void; onAction: (message: string) => void }) {
  const [items, setItems] = useState<Operation[]>([]); const [selectedId, setSelectedId] = useState(''); const [loading, setLoading] = useState(true)
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false); const [denyMode, setDenyMode] = useState(false); const [reason, setReason] = useState('')
  const load = useCallback(async () => { setLoading(true); setError(''); try { const rows = await request<Operation[]>('/api/v1/approvals/pending', token); setItems(rows); setSelectedId((current) => rows.some((row) => row.id === current) ? current : rows[0]?.id ?? '') } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not load approvals.') } finally { setLoading(false) } }, [token])
  useEffect(() => scheduleEffectTask(() => { if (role !== 'agent') void load() }), [load, refreshKey, role])
  const filtered = useMemo(() => { const q = query.trim().toLowerCase(); return q ? items.filter((item) => `${item.vendor_name} ${item.invoice_id} ${item.principal_name} ${item.amount_minor} ${item.destination}`.toLowerCase().includes(q)) : items }, [items, query])
  const selected = filtered.find((item) => item.id === selectedId) ?? filtered[0]
  const decide = async (decision: 'approve' | 'deny') => {
    if (!selected || busy) return
    setBusy(true)
    try {
      if (decision === 'approve') { await request(`/api/v1/payments/${selected.id}/approve`, token, { method: 'POST' }); onAction(`Operation ${shortId(selected.id)} approved.`) }
      else { await request(`/api/v1/payments/${selected.id}/deny`, token, { method: 'POST', body: JSON.stringify({ reason }) }); onAction(`Operation ${shortId(selected.id)} denied.`) }
      setDenyMode(false); setReason(''); await load()
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Decision could not be saved.'); onRefresh() }
    finally { setBusy(false) }
  }
  return <>
    <PageHeading title="Approval inbox" description={role === 'agent' ? 'Approval access is reserved for approver and admin identities.' : 'Review the resolved effect before granting authority to act.'} action={role === 'agent' ? undefined : <button className="secondary-button" onClick={() => void load()} disabled={loading}><RefreshCw size={15} className={loading ? 'spin' : ''} />Refresh</button>} />
    {role === 'agent' ? <div className="notice-band" role="status"><KeyRound size={17} /><span><strong>Approver access required.</strong> This agent can propose operations but cannot review or approve them. Sign in with an approver or admin token to open the pending queue.</span></div> : <>
    <div className="queue-summary"><div className="summary-count"><span className="summary-label">Pending review</span><strong>{loading ? '—' : items.length}</strong></div><p>Approval applies to the exact amount, destination and resource versions in the selected request.</p><div className="summary-role"><Fingerprint size={16} /><span>{role} access</span></div></div>
    {error && <InlineError message={error} onRetry={() => void load()} />}
    <section className="approval-workspace" aria-label="Pending approval operations">
      <div className="queue-pane"><div className="queue-toolbar"><div className="queue-title">Pending operations <span>{loading ? '…' : items.length}</span></div><div className="queue-controls"><label className="search-field"><Search size={15} /><input value={query} onChange={(event) => onQuery(event.target.value)} placeholder="Search requests" aria-label="Search requests" /></label></div></div>
        <div className="table-scroll" role="region" aria-label="Pending operations table" tabIndex={0}><table className="operations-table"><thead><tr><th>Operation</th><th>Amount</th><th>Agent</th><th>Status</th><th>Submitted</th><th><span className="sr-only">Details</span></th></tr></thead><tbody>
          {loading && <tr><td colSpan={6}><LoadingRows /></td></tr>}
          {!loading && filtered.map((item) => <tr key={item.id} className={selected?.id === item.id ? 'selected-row' : ''} onClick={() => { setSelectedId(item.id); setDenyMode(false) }} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') setSelectedId(item.id) }} tabIndex={0} aria-selected={selected?.id === item.id}>
            <td><div className="operation-cell"><span className="file-mark"><FileText size={17} /></span><span><strong>{item.vendor_name ?? item.vendor_id}</strong><small>Invoice {item.invoice_id}</small></span></div></td><td className="amount-cell">{money(item.amount_minor, item.currency)}</td><td>{item.principal_name ?? shortId(item.principal_id)}</td><td><StatusLabel state={item.state} /></td><td className="date-cell">{stamp(item.created_at)}</td><td><ChevronRight size={15} className="row-chevron" /></td>
          </tr>)}
          {!loading && filtered.length === 0 && items.length > 0 && <tr><td colSpan={6}><EmptyQueue hasItems /></td></tr>}
        </tbody></table></div>
        <div className="table-foot"><span>Showing {loading ? '—' : filtered.length} of {loading ? '—' : items.length} pending operations</span><button className="text-button" onClick={() => { onQuery(''); void load() }}>Clear search <X size={13} /></button></div>
      </div>
      <aside className="detail-pane" aria-label="Selected operation details">
        {selected ? <><div className="detail-heading"><span className="detail-file"><FileText size={20} /></span><div><h2>{selected.vendor_name ?? selected.vendor_id}</h2><p>Invoice {selected.invoice_id}</p></div><button className="icon-button detail-more" onClick={() => { void navigator.clipboard.writeText(selected.id).then(() => onAction('Operation ID copied.')).catch(() => onAction(`Operation ID: ${selected.id}`)) }} aria-label="Copy operation ID" title="Copy operation ID"><Copy size={17} /></button></div>
          <StatusLabel state={selected.state} large /><div className="effect-title"><span>Resolved effect</span><span className="effect-verified"><ShieldCheck size={14} />Bound</span></div>
          <div className="detail-rows"><DetailRow label="Action" value={selected.action === 'invoice.reverse' ? 'Authorized payment reversal' : 'Invoice payment'} />{selected.reverses_operation_id && <DetailRow label="Reverses payment" value={shortId(selected.reverses_operation_id)} mono />}<DetailRow label="Amount" value={money(selected.amount_minor, selected.currency)} strong /><DetailRow label="Vendor" value={selected.vendor_name ?? selected.vendor_id} /><DetailRow label="Agent" value={selected.principal_name ?? shortId(selected.principal_id)} /><DetailRow label="Destination" value={selected.destination} mono /><DetailRow label="Invoice version" value={`v${selected.invoice_version}`} /><DetailRow label="Vendor version" value={`v${selected.vendor_version}`} /></div>
          <div className="digest-block"><div><span>Effect digest</span><span>SHA-256</span></div><code>{selected.effect_digest}</code></div>
          {denyMode && <div className="deny-form"><label htmlFor="deny-reason">Reason for denial <span>(required)</span></label><textarea id="deny-reason" value={reason} onChange={(event) => setReason(event.target.value)} maxLength={500} rows={3} placeholder="Explain what needs to change before this can be approved." /><div className="deny-actions"><button className="secondary-button" onClick={() => { setDenyMode(false); setReason('') }}>Cancel</button><button className="deny-confirm" disabled={!reason.trim() || busy} onClick={() => void decide('deny')}>{busy ? 'Saving…' : 'Confirm denial'}</button></div></div>}
          {selected.state === 'awaiting_approval' && !denyMode && <div className="decision-actions"><button className="secondary-button deny-button" onClick={() => setDenyMode(true)}><X size={15} />Deny</button><button className="primary-button approve-button" disabled={busy} onClick={() => void decide('approve')}><Check size={16} />{busy ? 'Saving…' : 'Approve operation'}</button></div>}
          <div className="timeline"><h3>Operation timeline</h3><TimelineItem icon={<ArrowUpRight />} title="Operation proposed" detail={selected.principal_name ?? shortId(selected.principal_id)} time={stamp(selected.created_at)} active /><TimelineItem icon={<Clock3 />} title="Awaiting approval" detail="Exact effect is ready for review" time={stamp(selected.created_at)} /></div>
        </> : <div className="detail-empty"><FileText size={28} /><strong>Your inbox is clear</strong><p>There are no pending requests to inspect.</p></div>}
      </aside>
    </section></>}
  </>
}

function OverviewPage({ token, refreshKey, runtimeStatus, onNavigate }: { token: string; refreshKey: number; runtimeStatus: RuntimeStatus; onNavigate: (view: View) => void }) {
  const [data, setData] = useState<Overview | null>(null); const [error, setError] = useState('')
  useEffect(() => { request<Overview>('/api/v1/overview', token).then(setData).catch((problem) => setError(problem.message)) }, [token, refreshKey])
  const statusLabel = runtimeStatus === 'checking' ? 'Checking services' : runtimeStatus === 'ready' ? 'API and database ready' : 'Service unavailable'
  return <><PageHeading title="Overview" description="A live view of protected resources and authorized activity." action={<div className={`secure-state runtime-${runtimeStatus}`}><span className="footer-dot" />{statusLabel}</div>} />
    {error && <InlineError message={error} onRetry={() => window.location.reload()} />}
    <div className="overview-stat-row"><StatBlock label="Pending approvals" value={data?.pending_approvals ?? '—'} detail="Requests awaiting review" icon={<Clock3 />} accent="amber" onClick={() => onNavigate('Approvals')} /><StatBlock label="Protected invoices" value={data?.invoice_count ?? '—'} detail="Tenant-scoped resources" icon={<FileText />} accent="blue" onClick={() => onNavigate('Finance')} /><StatBlock label="Committed operations" value={data?.committed_operations ?? '—'} detail="Recorded in the ledger" icon={<BadgeCheck />} accent="teal" onClick={() => onNavigate('Operations')} /></div>
    <section className="overview-lower"><div className="overview-panel budget-panel"><div className="panel-heading"><div><h2>Shared payment budget</h2><p>Current tenant allowance</p></div><WalletCards size={19} /></div>
      {data?.budget ? <><div className="budget-amount">{money(data.budget.spent_minor)} <span>of {money(data.budget.limit_minor)}</span></div><div className="budget-track"><span style={{ width: `${Math.min(100, data.budget.limit_minor ? data.budget.spent_minor / data.budget.limit_minor * 100 : 0)}%` }} /></div><div className="budget-foot"><span>{money(data.budget.limit_minor - data.budget.spent_minor)} remaining</span><span>Version {data.budget.version}</span></div></> : <p className="empty-copy">No budget is configured for this workspace.</p>}</div>
      <div className="overview-panel recent-panel"><div className="panel-heading"><div><h2>Recent operations</h2><p>Latest persisted activity</p></div><button className="text-button" onClick={() => onNavigate('Operations')}>View all <ArrowUpRight size={14} /></button></div>
        {data?.recent_operations.length ? <div className="recent-list">{data.recent_operations.slice(0, 5).map((operation) => <button className="recent-item" key={operation.id} onClick={() => onNavigate(operation.state === 'awaiting_approval' ? 'Approvals' : 'Operations')}><span className={`recent-icon state-${operation.state}`}><FileText size={16} /></span><span className="recent-copy"><strong>{operation.vendor_id}</strong><small>{operation.invoice_id} · {stamp(operation.created_at)}</small></span><span className="recent-amount">{money(operation.amount_minor, operation.currency)}</span><StatusLabel state={operation.state} /></button>)}</div> : <div className="empty-copy">No operations have been recorded yet.</div>}</div></section>
    <div className="trust-note"><ShieldCheck size={17} /><span>Agent proposals are not effects. Settlement requires approval, fresh dependency checks and an atomic database commit.</span></div>
  </>
}

function FinancePage({ token, role, refreshKey, onAction, onRefresh }: { token: string; role: Role; refreshKey: number; onAction: (message: string) => void; onRefresh: () => void }) {
  const [invoices, setInvoices] = useState<Invoice[]>([])
  const [accounts, setAccounts] = useState<FinanceAccountView[]>([])
  const [journal, setJournal] = useState<JournalEntryView[]>([])
  const [vendors, setVendors] = useState<Vendor[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busyId, setBusyId] = useState('')
  const [vendorDraft, setVendorDraft] = useState({ name: '', destination: '' })
  const [vendorCreateKey, setVendorCreateKey] = useState(() => crypto.randomUUID())
  const [editingVendor, setEditingVendor] = useState<Vendor | null>(null)
  const [invoiceDraft, setInvoiceDraft] = useState({ vendor_id: '', amount: '', currency: 'USD' })
  const [invoiceCreateKey, setInvoiceCreateKey] = useState(() => crypto.randomUUID())

  const load = useCallback(async () => {
    setLoading(true); setError('')
    try {
      const invoicePromise = request<Invoice[]>('/api/v1/invoices?limit=100', token)
      const financePromise = role === 'agent' ? Promise.resolve(null) : Promise.all([
        request<FinanceAccountView[]>('/api/v1/finance/accounts', token),
        request<JournalEntryView[]>('/api/v1/finance/ledger', token),
      ])
      const vendorPromise = role === 'admin' ? request<Vendor[]>('/api/v1/vendors', token) : Promise.resolve(null)
      const [invoiceRows, financeData, vendorRows] = await Promise.all([invoicePromise, financePromise, vendorPromise])
      setInvoices(invoiceRows)
      if (financeData) {
        const [accountRows, journalRows] = financeData
        setAccounts(accountRows); setJournal(journalRows)
        const cashCurrency = accountRows.find((account) => account.code === 'operating_cash')?.currency
        if (cashCurrency) setInvoiceDraft((current) => ({ ...current, currency: cashCurrency }))
      }
      if (vendorRows) setVendors(vendorRows)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not load the finance workspace.') }
    finally { setLoading(false) }
  }, [token, role])
  useEffect(() => scheduleEffectTask(() => { void load() }), [load, refreshKey])

  const requestApproval = async (invoice: Invoice) => {
    setBusyId(invoice.id)
    try {
      await request('/api/v1/payments/prepare', token, { method: 'POST', body: JSON.stringify({ invoice_id: invoice.id, idempotency_key: crypto.randomUUID() }) })
      onAction(`Approval requested for ${invoice.id}.`); await load()
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Request failed.'); onRefresh() }
    finally { setBusyId('') }
  }
  const requestReversal = async (invoice: Invoice) => {
    if (!invoice.original_payment_operation_id) return
    setBusyId(invoice.id)
    try {
      await request('/api/v1/payments/reversals/prepare', token, { method: 'POST', body: JSON.stringify({ original_operation_id: invoice.original_payment_operation_id, idempotency_key: crypto.randomUUID() }) })
      onAction(`Reversal approval requested for ${invoice.id}.`); onRefresh()
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Reversal request failed.'); onRefresh() }
    finally { setBusyId('') }
  }
  const saveVendor = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault(); setBusyId('vendor'); setError('')
    try {
      const body = editingVendor
        ? { expected_version: editingVendor.version, name: vendorDraft.name, destination: vendorDraft.destination, active: editingVendor.active }
        : { ...vendorDraft, idempotency_key: vendorCreateKey }
      await request(editingVendor ? `/api/v1/vendors/${editingVendor.id}` : '/api/v1/vendors', token, {
        method: editingVendor ? 'PUT' : 'POST', body: JSON.stringify(body),
      })
      onAction(editingVendor ? 'Vendor changes saved.' : 'Vendor added to this workspace.')
      setEditingVendor(null); setVendorDraft({ name: '', destination: '' }); setVendorCreateKey(crypto.randomUUID()); await load()
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Vendor could not be saved.') }
    finally { setBusyId('') }
  }
  const editVendor = (vendor: Vendor) => {
    setEditingVendor(vendor); setVendorDraft({ name: vendor.name, destination: vendor.destination })
  }
  const toggleVendor = async (vendor: Vendor) => {
    setBusyId(vendor.id); setError('')
    try {
      await request(`/api/v1/vendors/${vendor.id}`, token, { method: 'PUT', body: JSON.stringify({
        expected_version: vendor.version, name: vendor.name, destination: vendor.destination, active: !vendor.active,
      }) })
      onAction(vendor.active ? 'Vendor disabled; pending payments will fail commit checks.' : 'Vendor reactivated.')
      await load()
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Vendor status could not be changed.') }
    finally { setBusyId('') }
  }
  const addInvoice = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault(); const amountMinor = parseMoneyMinor(invoiceDraft.amount)
    if (!amountMinor) { setError('Enter a positive amount with up to two decimal places.'); return }
    setBusyId('invoice'); setError('')
    try {
      const result = await request<{ id: string }>('/api/v1/invoices', token, { method: 'POST', body: JSON.stringify({
        vendor_id: invoiceDraft.vendor_id, amount_minor: amountMinor,
        currency: invoiceDraft.currency, idempotency_key: invoiceCreateKey,
      }) })
      onAction(`Invoice ${result.id} created and posted to the journal.`)
      setInvoiceDraft((current) => ({ ...current, amount: '' })); setInvoiceCreateKey(crypto.randomUUID()); await load(); onRefresh()
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Invoice could not be created.') }
    finally { setBusyId('') }
  }

  return <><PageHeading title="Finance workspace" description="Manage synthetic procurement records and prepare bounded payment requests." action={<button className="secondary-button" onClick={() => void load()} disabled={loading}><RefreshCw size={15} />Refresh</button>} />
    <div className="finance-callout"><ShieldCheck size={18} /><div><strong>Every payment stays behind the approval boundary</strong><p>Preparing a payment creates a request only. A separate approver must review the destination and amount before the agent can commit.</p></div></div>
    {error && <InlineError message={error} onRetry={() => void load()} />}
    {role === 'admin' && <section className="finance-admin-area" aria-label="Finance administration">
      <div className="data-panel-heading"><div><h2>Procurement setup</h2><p>Maintain vendor destinations and create invoices with balanced journal postings.</p></div><span className="data-context"><ShieldCheck size={15} />Administrator</span></div>
      <div className="finance-admin-grid">
        <form className="finance-admin-form" onSubmit={saveVendor}>
          <h3>{editingVendor ? 'Edit vendor' : 'Add vendor'}</h3>
          <label>Vendor name<input value={vendorDraft.name} onChange={(event) => { setVendorDraft((value) => ({ ...value, name: event.target.value })); if (!editingVendor) setVendorCreateKey(crypto.randomUUID()) }} maxLength={200} required /></label>
          <label>Settlement destination<input value={vendorDraft.destination} onChange={(event) => { setVendorDraft((value) => ({ ...value, destination: event.target.value })); if (!editingVendor) setVendorCreateKey(crypto.randomUUID()) }} maxLength={200} required /></label>
          <div className="finance-admin-actions"><button className="primary-button" disabled={busyId === 'vendor'}>{busyId === 'vendor' ? 'Saving…' : editingVendor ? 'Save vendor' : 'Create vendor'}<Plus size={15} /></button>{editingVendor && <button type="button" className="secondary-button" onClick={() => { setEditingVendor(null); setVendorDraft({ name: '', destination: '' }) }}>Cancel</button>}</div>
        </form>
        <form className="finance-admin-form" onSubmit={addInvoice}>
          <h3>Create invoice</h3>
          <label>Vendor<select value={invoiceDraft.vendor_id} onChange={(event) => { setInvoiceDraft((value) => ({ ...value, vendor_id: event.target.value })); setInvoiceCreateKey(crypto.randomUUID()) }} required><option value="">Select a vendor</option>{vendors.filter((vendor) => vendor.active).map((vendor) => <option key={vendor.id} value={vendor.id}>{vendor.name}</option>)}</select></label>
          <label>Amount ({invoiceDraft.currency})<input inputMode="decimal" placeholder="0.00" value={invoiceDraft.amount} onChange={(event) => { setInvoiceDraft((value) => ({ ...value, amount: event.target.value })); setInvoiceCreateKey(crypto.randomUUID()) }} required /></label>
          <button className="primary-button" disabled={busyId === 'invoice' || vendors.every((vendor) => !vendor.active)}>{busyId === 'invoice' ? 'Posting…' : 'Create and post invoice'}<Plus size={15} /></button>
        </form>
      </div>
      <div className="finance-vendor-list"><h3>Vendor registry <span>{vendors.length}</span></h3>{vendors.length ? vendors.map((vendor) => <article key={vendor.id} className="finance-vendor-row"><div><strong>{vendor.name}</strong><code>{vendor.destination}</code><small>{vendor.id} · v{vendor.version}</small></div><span className={`vendor-state ${vendor.active ? 'active' : 'inactive'}`}>{vendor.active ? 'Active' : 'Inactive'}</span><button className="small-secondary" onClick={() => editVendor(vendor)}>Edit</button><button className="small-secondary" onClick={() => void toggleVendor(vendor)} disabled={busyId === vendor.id}>{vendor.active ? 'Disable' : 'Enable'}</button></article>) : <p className="empty-copy">Add a vendor to create procurement invoices.</p>}</div>
    </section>}
    <section className="data-panel"><div className="data-panel-heading"><div><h2>Invoices</h2><p>{loading ? 'Loading protected resources…' : `${invoices.length} synthetic resource${invoices.length === 1 ? '' : 's'}`}</p></div><span className="data-context"><Fingerprint size={15} />Tenant scoped</span></div>
      <div className="table-scroll" role="region" aria-label="Invoice table" tabIndex={0}><table className="data-table"><thead><tr><th>Invoice</th><th>Vendor</th><th>Amount</th><th>Version</th><th>Status</th><th>Action</th></tr></thead><tbody>
        {loading && <tr><td colSpan={6}><LoadingRows /></td></tr>}
        {!loading && invoices.map((invoice) => <tr key={invoice.id}><td><div className="invoice-id"><FileText size={16} /><strong>{invoice.id}</strong></div></td><td>{invoice.vendor_name}</td><td className="amount-cell">{money(invoice.amount_minor, invoice.currency)}</td><td className="mono-cell">v{invoice.version}</td><td>{invoice.reversed ? <StatusLabel state="reversed" /> : <StatusLabel state={invoice.settled ? 'settled' : 'unsettled'} />}</td><td>{invoice.reversed ? <span className="quiet-state"><Check size={14} />Reversed</span> : invoice.settled ? role === 'agent' && invoice.original_payment_operation_id ? <button className="small-secondary" onClick={() => void requestReversal(invoice)} disabled={busyId === invoice.id}>{busyId === invoice.id ? 'Preparing…' : 'Request reversal'}<ArrowUpRight size={14} /></button> : <span className="quiet-state"><Check size={14} />Settled</span> : role === 'agent' ? <button className="small-primary" onClick={() => void requestApproval(invoice)} disabled={busyId === invoice.id}>{busyId === invoice.id ? 'Preparing…' : 'Request approval'}<ArrowUpRight size={14} /></button> : <span className="quiet-state"><KeyRound size={14} />Agent action</span>}</td></tr>)}
        {!loading && invoices.length === 0 && <tr><td colSpan={6}><EmptyInline icon={<FileText />} title="No invoices in this workspace" detail="Create one in Procurement setup to begin." /></td></tr>}
      </tbody></table></div></section>
    {role !== 'agent' && <>
      <section className="finance-account-grid" aria-label="General ledger balances">{accounts.map((account) => <article className="finance-account-card" key={account.id}><span>{account.account_type}</span><strong>{money(account.balance_minor, account.currency)}</strong><small>{account.name} · {account.code}</small></article>)}</section>
      <section className="data-panel finance-journal"><div className="data-panel-heading"><div><h2>Double-entry journal</h2><p>Every invoice and protected operation has equal debit and credit lines.</p></div><span className="data-context"><CheckCircle2 size={15} />{journal.filter((entry) => entry.balanced).length}/{journal.length} balanced</span></div>
        {loading ? <LoadingRows /> : journal.length ? <div className="finance-journal-list">{journal.map((entry) => <article className="finance-journal-entry" key={entry.id}><div className="finance-journal-entry-head"><span className={`receipt-verification ${entry.balanced ? 'verified' : 'unverified'}`}>{entry.balanced ? 'Balanced' : 'Invalid'}</span><strong>{entry.entry_kind === 'opening' ? 'Opening balances' : entry.entry_kind === 'invoice' ? 'Invoice created' : entry.entry_kind === 'reversal' ? 'Authorized reversal' : 'Invoice payment'}</strong><time>{new Date(entry.created_at).toLocaleString()}</time></div><div className="finance-posting-lines">{entry.postings.map((posting) => <div key={posting.id}><span>{posting.account_name}</span><span className={`posting-${posting.side}`}>{posting.side === 'debit' ? 'DR' : 'CR'} {money(posting.amount_minor, posting.currency)}</span></div>)}</div><code>{entry.operation_id ? `Operation ${shortId(entry.operation_id)}` : entry.invoice_id ? `Invoice ${shortId(entry.invoice_id)}` : 'Opening journal'} · {entry.id}</code></article>)}</div> : <div className="grant-empty"><WalletCards size={22} /><strong>No journal entries yet</strong><p>Opening balances appear after finance accounts are initialized.</p></div>}
      </section>
    </>}
  </>
}

function OperationsPage({ token, role, refreshKey, onAction, onRefresh }: { token: string; role: Role; refreshKey: number; onAction: (message: string) => void; onRefresh: () => void }) {
  const [items, setItems] = useState<Operation[]>([]); const [loading, setLoading] = useState(true); const [error, setError] = useState(''); const [busyId, setBusyId] = useState('')
  const [receipt, setReceipt] = useState<{ value: SignedReceipt; verified: boolean } | null>(null)
  const load = useCallback(async () => { setLoading(true); setError(''); try { setItems(await request<Operation[]>('/api/v1/operations?limit=100', token)) } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not load operations.') } finally { setLoading(false) } }, [token])
  useEffect(() => scheduleEffectTask(() => { void load() }), [load, refreshKey])
  const commit = async (item: Operation) => { setBusyId(item.id); try { await request(`/api/v1/payments/${item.id}/commit`, token, { method: 'POST' }); onAction(`${item.action === 'invoice.reverse' ? 'Reversal' : 'Payment'} for ${item.invoice_id} committed and recorded.`); await load(); onRefresh() } catch (problem) { setError(problem instanceof Error ? problem.message : 'Commit failed.'); onRefresh() } finally { setBusyId('') } }
  const inspectReceipt = async (item: Operation) => {
    setError('')
    try {
      const value = await request<SignedReceipt>(`/api/v1/payments/${item.id}/receipt`, token)
      const key = await request<{ algorithm: string; key_id: string; public_key: string }>('/api/v1/capabilities/verification-key', token)
      setReceipt({ value, verified: await verifySignedEvidence(value, key) })
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Receipt could not be checked.') }
  }
  return <><PageHeading title="Operations" description="Inspect persisted decisions and outcomes from the protected runtime." action={<button className="secondary-button" onClick={() => void load()} disabled={loading}><RefreshCw size={15} />Refresh</button>} />
    {error && <InlineError message={error} onRetry={() => void load()} />}
    <section className="data-panel operations-panel"><div className="data-panel-heading"><div><h2>Operation history</h2><p>{loading ? 'Loading recorded operations…' : `${items.length} operation${items.length === 1 ? '' : 's'} · newest first`}</p></div><span className="data-context"><Activity size={15} />Durable state</span></div>
      <div className="table-scroll" role="region" aria-label="Operation history table" tabIndex={0}><table className="data-table"><thead><tr><th>Operation</th><th>Amount</th><th>State</th><th>Effect digest</th><th>Updated</th><th>Action</th></tr></thead><tbody>
        {loading && <tr><td colSpan={6}><LoadingRows /></td></tr>}
        {!loading && items.map((item) => <tr key={item.id}><td><div className="operation-cell"><span className="file-mark"><FileText size={16} /></span><span><strong>{item.vendor_name ?? item.vendor_id}</strong><small>{item.invoice_id} · {shortId(item.id)}</small></span></div></td><td className="amount-cell">{money(item.amount_minor, item.currency)}</td><td><StatusLabel state={item.state} /></td><td><code className="digest-short">{shortId(item.effect_digest)}</code></td><td className="date-cell">{stamp(item.committed_at ?? item.decided_at ?? item.created_at)}</td><td>{item.state === 'committed' ? <button className="small-secondary" onClick={() => void inspectReceipt(item)}><BadgeCheck size={14} />Receipt</button> : role === 'agent' && item.state === 'authorized' ? <button className="small-primary" onClick={() => void commit(item)} disabled={busyId === item.id}>{busyId === item.id ? 'Committing…' : 'Commit'}<ArrowUpRight size={14} /></button> : <span className="quiet-state"><CheckCircle2 size={14} />Tracked</span>}</td></tr>)}
        {!loading && items.length === 0 && <tr><td colSpan={6}><EmptyInline icon={<Activity />} title="No operations recorded" detail="Requests and decisions will appear here." /></td></tr>}
      </tbody></table></div></section>
    {receipt && <ReceiptPanel receipt={receipt.value} verified={receipt.verified} onClose={() => setReceipt(null)} />}
  </>
}

async function verifySignedEvidence(receipt: SignedReceipt, key: { algorithm: string; key_id: string; public_key: string }): Promise<boolean> {
  if (key.algorithm !== 'Ed25519' || key.key_id !== receipt.key_id || !globalThis.crypto?.subtle) return false
  try {
    const claims = JSON.parse(receipt.claims) as { schema?: string; receipt_id?: string; key_id?: string }
    if (claims.schema !== 'secura.execution_receipt.v1' || claims.receipt_id !== receipt.id || claims.key_id !== receipt.key_id) return false
    const publicRaw = decodeBase64Url(key.public_key)
    const fingerprint = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', publicRaw)), (byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32)
    if (fingerprint !== receipt.key_id) return false
    const publicKey = await crypto.subtle.importKey('raw', publicRaw, { name: 'Ed25519' }, false, ['verify'])
    return crypto.subtle.verify({ name: 'Ed25519' }, publicKey, decodeBase64Url(receipt.signature), new TextEncoder().encode(receipt.claims))
  } catch { return false }
}

function decodeBase64Url(value: string): ArrayBuffer {
  const normalized = value.replaceAll('-', '+').replaceAll('_', '/')
  const binary = atob(normalized + '='.repeat((4 - normalized.length % 4) % 4))
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index)
  return bytes.buffer
}

function ReceiptPanel({ receipt, verified, onClose }: { receipt: SignedReceipt; verified: boolean; onClose: () => void }) {
  const claims = JSON.parse(receipt.claims) as Record<string, unknown>
  const save = () => {
    const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob); const anchor = document.createElement('a')
    anchor.href = url; anchor.download = `secura-receipt-${receipt.id}.json`; anchor.click(); URL.revokeObjectURL(url)
  }
  return <section className="receipt-panel" aria-label="Signed execution receipt">
    <div className="receipt-panel-head"><div><span className={`receipt-verification ${verified ? 'verified' : 'unverified'}`}><ShieldCheck size={15} />{verified ? 'Signature verified' : 'Signature could not be verified'}</span><h2>Execution receipt</h2><p>Public-key verification ran in this browser. Export this evidence for independent review.</p></div><button className="icon-button" onClick={onClose} aria-label="Close receipt"><X size={17} /></button></div>
    <div className="receipt-details"><DetailRow label="Receipt ID" value={receipt.id} mono /><DetailRow label="Operation" value={receipt.operation_id} mono /><DetailRow label="Effect digest" value={String(claims.effect_digest ?? '—')} mono /><DetailRow label="Actor / approver" value={`${String(claims.actor_id ?? '—')} / ${String(claims.approver_id ?? '—')}`} mono /><DetailRow label="Ledger entry" value={String(claims.ledger_entry_id ?? '—')} mono /><DetailRow label="Recorded amount" value={money(Number(claims.amount_minor ?? 0), String(claims.currency ?? 'USD'))} strong /><DetailRow label="Committed at" value={stamp(String(claims.committed_at ?? ''))} /></div>
    <div className="receipt-signature"><span>Ed25519 signature · key {receipt.key_id.slice(0, 12)}</span><code>{receipt.signature}</code></div>
    <button className="secondary-button" onClick={save}><FileText size={14} />Download signed receipt</button>
  </section>
}

function IdentityPage({ principal }: { principal: Principal }) {
  const labels: Record<Role, string> = {
    agent: 'Can inspect scoped resources and propose protected operations.',
    approver: 'Can review exact effects and approve or deny pending operations.',
    admin: 'Can administer the local workspace and review protected activity.',
  }
  return <>
    <PageHeading title="Identity & access" description="Inspect the authenticated principal and the authority attached to this session." />
    <section className="data-panel access-panel">
      <div className="data-panel-heading"><div><h2>Current principal</h2><p>Identity is derived from the authenticated bearer credential.</p></div><Fingerprint size={19} /></div>
      <div className="identity-grid">
        <div className="identity-avatar"><Fingerprint size={28} /></div>
        <div><span className="identity-label">Principal</span><strong>{principal.name}</strong></div>
        <div><span className="identity-label">Role</span><strong className="role-chip">{principal.role}</strong></div>
        <div><span className="identity-label">Tenant</span><strong>{principal.tenant_id}</strong></div>
        <div><span className="identity-label">Principal ID</span><code>{principal.id}</code></div>
      </div>
      <div className="identity-boundary"><ShieldCheck size={18} /><div><strong>Session authority</strong><p>{labels[principal.role]} The token remains in memory for this tab and is cleared when you sign out.</p></div></div>
    </section>
  </>
}

function DocumentsPage({ token, principal, refreshKey, onAction, onRefresh }: { token: string; principal: Principal; refreshKey: number; onAction: (message: string) => void; onRefresh: () => void }) {
  const [documents, setDocuments] = useState<ProtectedDocumentView[]>([])
  const [teams, setTeams] = useState<DocumentTeamView[]>([])
  const [versions, setVersions] = useState<Record<string, DocumentVersionView[]>>({})
  const [disclosure, setDisclosure] = useState<Disclosure | null>(null)
  const [createForm, setCreateForm] = useState({ id: '', title: '', classification: 'internal', content: '{\n  "summary": "",\n  "owner": ""\n}', fields: 'summary, owner' })
  const [versionForm, setVersionForm] = useState<Record<string, { expected: number; title: string; classification: string; content: string; fields: string }>>({})
  const [showCreate, setShowCreate] = useState(false)
  const [verified, setVerified] = useState(false)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    setLoading(true); setError('')
    try {
      const rows = await request<ProtectedDocumentView[]>('/api/v1/documents', token)
      setDocuments(rows)
      if (principal.role === 'admin') {
        const [teamRows, history] = await Promise.all([
          request<DocumentTeamView[]>('/api/v1/document-teams', token),
          Promise.all(rows.map(async (row) => {
          try { return [row.id, await request<DocumentVersionView[]>(`/api/v1/documents/${encodeURIComponent(row.id)}/versions`, token)] as const }
          catch { return [row.id, []] as const }
          })),
        ])
        setTeams(teamRows)
        setVersions(Object.fromEntries(history))
        setVersionForm((current) => Object.fromEntries(rows.map((row) => [row.id, current[row.id] ?? { expected: row.version, title: row.title, classification: row.classification, content: '{\n  "summary": "",\n  "owner": ""\n}', fields: 'summary, owner' }])))
      }
    }
    catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not load protected documents.') }
    finally { setLoading(false) }
  }, [token, principal.role])
  const createDocument = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault(); setBusy('create'); setError('')
    try {
      const content = JSON.parse(createForm.content) as Record<string, unknown>
      const created = await request<ProtectedDocumentView>('/api/v1/documents', token, { method: 'POST', body: JSON.stringify({ id: createForm.id.trim(), title: createForm.title.trim(), classification: createForm.classification.trim(), content, projection_fields: createForm.fields.split(',').map((field) => field.trim()).filter(Boolean) }) })
      setShowCreate(false); setCreateForm({ id: '', title: '', classification: 'internal', content: '{\n  "summary": "",\n  "owner": ""\n}', fields: 'summary, owner' }); await load(); onAction(`Protected document created at immutable version ${created.version}.`)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Document creation failed.') }
    finally { setBusy('') }
  }
  const publishVersion = async (document: ProtectedDocumentView) => {
    const form = versionForm[document.id]
    if (!form) return
    setBusy(document.id); setError('')
    try {
      const content = JSON.parse(form.content) as Record<string, unknown>
      const result = await request<DocumentVersionView>(`/api/v1/documents/${encodeURIComponent(document.id)}/versions`, token, { method: 'POST', body: JSON.stringify({ expected_version: form.expected, title: form.title.trim(), classification: form.classification.trim(), content, projection_fields: form.fields.split(',').map((field) => field.trim()).filter(Boolean) }) })
      setVersionForm((current) => ({ ...current, [document.id]: { ...form, expected: result.version, title: result.title, classification: result.classification } }))
      await load(); onAction(`Immutable document version ${result.version} published. Existing disclosure receipts remain bound to their original version.`)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Version publication failed.') }
    finally { setBusy('') }
  }
  const assignDocumentTeam = async (item: ProtectedDocumentView, teamId: string | null) => {
    setBusy(item.id); setError('')
    try {
      const result = await request<{ revoked_shares: number }>(`/api/v1/documents/${encodeURIComponent(item.id)}/team`, token, { method: 'PUT', body: JSON.stringify({ team_id: teamId }) })
      await load(); onAction(`Document team updated. ${result.revoked_shares} prior share(s) were revoked.`)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not assign the document team.') }
    finally { setBusy('') }
  }
  useEffect(() => scheduleEffectTask(() => { void load() }), [load, refreshKey])
  const release = async (document: ProtectedDocumentView) => {
    setBusy(document.id); setError('')
    try {
      const result = await request<Disclosure>(`/api/v1/documents/${encodeURIComponent(document.id)}/release`, token, {
        method: 'POST', body: JSON.stringify({ idempotency_key: crypto.randomUUID() }),
      })
      const key = await request<{ algorithm: string; key_id: string; public_key: string }>(`/api/v1/capabilities/verification-keys/${result.receipt.key_id}`, token)
      const ok = await verifyDisclosureEvidence(result, key)
      setDisclosure(result); setVerified(ok); await load()
      onAction(ok ? 'Document projection released and its disclosure signature verified.' : 'Document released, but local signature verification failed.')
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Document release failed.') }
    finally { setBusy('') }
  }
  const download = () => {
    if (!disclosure) return
    const blob = new Blob([JSON.stringify({ ...disclosure.receipt, projection: disclosure.projection }, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob); const anchor = document.createElement('a')
    anchor.href = url; anchor.download = `secura-disclosure-${disclosure.receipt.id}.json`; anchor.click(); URL.revokeObjectURL(url)
  }
  return <>
    <PageHeading title="Protected documents" description="Request only the resource owner's permitted projection. Each new release consumes one signed document-read unit." action={<button className="secondary-button" onClick={() => void load()} disabled={loading}><RefreshCw size={15} />Refresh</button>} />
    {error && <InlineError message={error} onRetry={() => void load()} />}
    {principal.role === 'admin' && <>
      <section className="data-panel document-admin-panel"><div className="data-panel-heading"><div><h2>Protected resource registry</h2><p>Owners publish immutable snapshots. Each update uses an expected-version check and creates an auditable version.</p></div><button className="primary-button" onClick={() => setShowCreate((value) => !value)}><FileText size={14} />{showCreate ? 'Close form' : 'Create document'}</button></div>
        {showCreate && <form className="document-author-form" onSubmit={(event) => void createDocument(event)}><div className="grant-form-grid"><label>Resource ID<input required minLength={1} maxLength={100} value={createForm.id} onChange={(event) => setCreateForm({ ...createForm, id: event.target.value })} placeholder="policy-handbook" /></label><label>Title<input required maxLength={200} value={createForm.title} onChange={(event) => setCreateForm({ ...createForm, title: event.target.value })} placeholder="Operations handbook" /></label><label>Classification<input required maxLength={40} value={createForm.classification} onChange={(event) => setCreateForm({ ...createForm, classification: event.target.value })} /></label><label>Released fields<input value={createForm.fields} onChange={(event) => setCreateForm({ ...createForm, fields: event.target.value })} /><span>Comma-separated allowlist for agent projections</span></label></div><label className="document-json-label">Source content (JSON)<textarea required rows={6} value={createForm.content} onChange={(event) => setCreateForm({ ...createForm, content: event.target.value })} /></label><button className="primary-button" disabled={busy === 'create'}>{busy === 'create' ? 'Creating…' : 'Create version 1'}</button></form>}
        {loading ? <LoadingRows /> : documents.length ? <div className="document-admin-list">{documents.map((item) => { const form = versionForm[item.id]; return <article className="document-admin-card" key={item.id}><div className="document-admin-heading"><div><span className="role-chip">{item.classification}</span><h3>{item.title}</h3><code>{item.id}</code></div><strong>Current v{item.version}</strong></div><label className="document-team-assignment">Access team<select value={item.team_id ?? ''} disabled={Boolean(busy)} onChange={(event) => void assignDocumentTeam(item, event.target.value || null)}><option value="">No additional team boundary</option>{teams.map((team) => <option value={team.id} key={team.id}>{team.name}</option>)}</select><span>Team assignment is enforced alongside document capabilities and revokes existing shares when changed.</span></label><div className="document-history"><span>Immutable history</span>{(versions[item.id] ?? []).map((entry) => <div key={entry.id}><b>v{entry.version}</b><span>{entry.classification} · {entry.title}</span><code>{entry.content_digest.slice(0, 20)}…</code></div>)}</div>{form && <details className="document-version-editor"><summary>Publish next version</summary><div className="grant-form-grid"><label>Expected current version<input type="number" min={1} value={form.expected} onChange={(event) => setVersionForm({ ...versionForm, [item.id]: { ...form, expected: Number(event.target.value) } })} /></label><label>Title<input value={form.title} onChange={(event) => setVersionForm({ ...versionForm, [item.id]: { ...form, title: event.target.value } })} /></label><label>Classification<input value={form.classification} onChange={(event) => setVersionForm({ ...versionForm, [item.id]: { ...form, classification: event.target.value } })} /></label><label>Released fields<input value={form.fields} onChange={(event) => setVersionForm({ ...versionForm, [item.id]: { ...form, fields: event.target.value } })} /></label></div><label className="document-json-label">New source content (JSON)<textarea rows={5} value={form.content} onChange={(event) => setVersionForm({ ...versionForm, [item.id]: { ...form, content: event.target.value } })} /></label><button className="secondary-button" disabled={Boolean(busy)} onClick={() => void publishVersion(item)}>{busy === item.id ? 'Publishing…' : `Publish immutable version ${item.version + 1}`}</button></details>}</article> })}</div> : <div className="grant-empty"><FileText size={24} /><strong>No protected documents yet</strong><p>Create a resource, then issue a scoped document-read capability to an agent.</p></div>}
      </section>
      <DocumentTeamsPanel token={token} refreshKey={refreshKey} onRefresh={onRefresh} onAction={onAction} />
    </>}
    {principal.role === 'approver' && <div className="notice-band"><ShieldCheck size={16} /><span>Protected resource content is released only to agents with an active, scoped document-read grant.</span></div>}
    {principal.role === 'agent' && <section className="data-panel"><div className="data-panel-heading"><div><h2>Resources available to this identity</h2><p>Only metadata covered by an active read or share grant is listed.</p></div><FileText size={19} /></div>
      {loading ? <LoadingRows /> : documents.length ? <div className="document-grid">{documents.map((item) => <article className="document-card" key={item.id}><div className="document-card-title"><FileText size={18} /><span className="role-chip">{item.classification}</span></div><h3>{item.title}</h3><p>Version {item.version} · {item.can_release ? `${item.available_releases} release${item.available_releases === 1 ? '' : 's'} available` : 'Share authority only'}</p><code>{item.id}</code>{item.can_release && <button className="primary-button" disabled={Boolean(busy) || (item.available_releases ?? 0) < 1} onClick={() => void release(item)}>{busy === item.id ? 'Releasing…' : 'Release permitted view'}<ArrowUpRight size={15} /></button>}</article>)}</div> : <div className="grant-empty"><FileText size={24} /><strong>No document access grants available</strong><p>An administrator must issue a scoped document.read or document.share capability.</p></div>}
    </section>}
    {principal.role === 'agent' && <DocumentSharingPanel token={token} principal={principal} documents={documents} refreshKey={refreshKey} onAction={onAction} />}
    {disclosure && <section className="data-panel disclosure-panel"><div className="data-panel-heading"><div><h2>{disclosure.title}</h2><p>Only this fixed projection was released from version {disclosure.document_version}.</p></div><span className={`receipt-verification ${verified ? 'verified' : 'unverified'}`}><ShieldCheck size={15} />{verified ? 'Signature verified' : 'Unverified signature'}</span></div>
      <dl className="projection-grid">{Object.entries(disclosure.projection).map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{typeof value === 'string' ? value : JSON.stringify(value)}</dd></div>)}</dl>
      <div className="receipt-signature"><span>Disclosure {shortId(disclosure.receipt.id)} · Ed25519 key {disclosure.receipt.key_id.slice(0, 12)}</span><code>{disclosure.receipt.signature}</code></div>
      <button className="secondary-button" onClick={download}><FileText size={14} />Download signed disclosure</button>
    </section>}
  </>
}

function DocumentTeamsPanel({ token, refreshKey, onRefresh, onAction }: { token: string; refreshKey: number; onRefresh: () => void; onAction: (message: string) => void }) {
  const [teams, setTeams] = useState<DocumentTeamView[]>([])
  const [agents, setAgents] = useState<AgentIdentity[]>([])
  const [name, setName] = useState('')
  const [selectedAgent, setSelectedAgent] = useState('')
  const [role, setRole] = useState<'member' | 'manager'>('member')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    try {
      const [teamRows, agentRows] = await Promise.all([
        request<DocumentTeamView[]>('/api/v1/document-teams', token),
        request<AgentIdentity[]>('/api/v1/principals/agents', token),
      ])
      setTeams(teamRows); setAgents(agentRows)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not load document teams.') }
  }, [token])
  useEffect(() => scheduleEffectTask(() => { void load() }), [load, refreshKey])
  const createTeam = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault(); setBusy(true); setError('')
    try {
      await request<DocumentTeamView>('/api/v1/document-teams', token, { method: 'POST', body: JSON.stringify({ name: name.trim() }) })
      setName(''); await load(); onRefresh(); onAction('Document team created and recorded in the audit chain.')
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not create the team.') }
    finally { setBusy(false) }
  }
  const addMember = async (team: DocumentTeamView) => {
    if (!selectedAgent) return
    setBusy(true); setError('')
    try {
      await request(`/api/v1/document-teams/${encodeURIComponent(team.id)}/members`, token, { method: 'POST', body: JSON.stringify({ principal_id: selectedAgent, role }) })
      await load(); onRefresh(); onAction(`Team membership added to ${team.name}.`)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not add the member.') }
    finally { setBusy(false) }
  }
  const revokeMember = async (team: DocumentTeamView, principalId: string) => {
    setBusy(true); setError('')
    try {
      const result = await request<{ revoked_shares: number }>(`/api/v1/document-teams/${encodeURIComponent(team.id)}/members/${encodeURIComponent(principalId)}/revoke`, token, { method: 'POST' })
      await load(); onRefresh(); onAction(`Membership revoked. ${result.revoked_shares} outstanding share(s) were also revoked.`)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not revoke membership.') }
    finally { setBusy(false) }
  }
  return <section className="data-panel document-team-panel">
    <div className="data-panel-heading"><div><h2>Document teams</h2><p>Team membership adds a live access boundary. Revocation immediately invalidates affected shares.</p></div><ShieldCheck size={19} /></div>
    {error && <InlineError message={error} onRetry={() => void load()} />}
    <form className="document-team-create" onSubmit={(event) => void createTeam(event)}><label>New team name<input required maxLength={100} value={name} onChange={(event) => setName(event.target.value)} placeholder="Incident response" /></label><button className="primary-button" disabled={busy || !name.trim()}>Create team</button></form>
    {teams.length ? <div className="document-team-grid">{teams.map((team) => {
      const availableAgents = agents.filter((agent) => !team.members.some((member) => member.principal_id === agent.id))
      return <article className="document-team-card" key={team.id}><div className="document-team-title"><div><h3>{team.name}</h3><code>{team.id}</code></div><span>{team.members.length} members</span></div>
        <div className="document-team-members">{team.members.map((member) => <div key={member.principal_id}><span><strong>{member.name}</strong><small>{member.role}</small></span><button type="button" className="document-share-revoke" disabled={busy} onClick={() => void revokeMember(team, member.principal_id)}>Revoke</button></div>)}{team.members.length === 0 && <p>No active agent members yet.</p>}</div>
        <div className="document-team-add"><select aria-label={`Agent to add to ${team.name}`} value={selectedAgent} onChange={(event) => setSelectedAgent(event.target.value)}><option value="">Select active agent</option>{availableAgents.map((agent) => <option key={agent.id} value={agent.id}>{agent.name}</option>)}</select><select aria-label="Team member role" value={role} onChange={(event) => setRole(event.target.value as 'member' | 'manager')}><option value="member">Member</option><option value="manager">Manager</option></select><button type="button" className="secondary-button" disabled={busy || !selectedAgent} onClick={() => void addMember(team)}>Add</button></div>
      </article>
    })}</div> : <div className="grant-empty"><ShieldCheck size={24} /><strong>No document teams yet</strong><p>Create a team to scope protected documents to active, named members.</p></div>}
  </section>
}

function DocumentSharingPanel({ token, principal, documents, refreshKey, onAction }: { token: string; principal: Principal; documents: ProtectedDocumentView[]; refreshKey: number; onAction: (message: string) => void }) {
  const now = useCurrentTime(60_000)
  const [agents, setAgents] = useState<AgentIdentity[]>([])
  const [capabilities, setCapabilities] = useState<Capability[]>([])
  const [shares, setShares] = useState<DocumentShareView[]>([])
  const [selectedDocument, setSelectedDocument] = useState('')
  const [recipientId, setRecipientId] = useState('')
  const [fields, setFields] = useState<string[]>([])
  const [readLimit, setReadLimit] = useState(2)
  const [expiryOverride, setExpiryOverride] = useState<{ capabilityId: string; value: string } | null>(null)
  const [prepareRequest, setPrepareRequest] = useState<{ fingerprint: string; key: string } | null>(null)
  const [readKeys, setReadKeys] = useState<Record<string, string>>({})
  const [latestRead, setLatestRead] = useState<SharedReadView | null>(null)
  const [readVerified, setReadVerified] = useState(false)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    setLoading(true); setError('')
    try {
      const [agentRows, capRows, shareRows] = await Promise.all([
        request<AgentIdentity[]>('/api/v1/principals/agents', token),
        request<Capability[]>('/api/v1/capabilities', token),
        request<DocumentShareView[]>('/api/v1/document-shares', token),
      ])
      setAgents(agentRows); setCapabilities(capRows); setShares(shareRows)
      setRecipientId((current) => agentRows.some((agent) => agent.id === current) ? current : agentRows[0]?.id ?? '')
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not load document share authority.') }
    finally { setLoading(false) }
  }, [token])
  useEffect(() => scheduleEffectTask(() => { void load() }), [load, refreshKey])
  const shareableDocuments = documents.filter((item) => item.can_share && item.share_capability_id)
  const document = shareableDocuments.find((item) => item.id === selectedDocument) ?? shareableDocuments[0]
  const shareCapability = capabilities.find((item) => item.id === document?.share_capability_id)
  const authorityExpiry = Date.parse(shareCapability?.expires_at ?? '')
  const safeDefaultExpiry = shareCapability ? Math.min(now + 4 * 60 * 60 * 1000, authorityExpiry - 60 * 1000) : Number.NaN
  const defaultExpiresAt = Number.isFinite(safeDefaultExpiry) && safeDefaultExpiry > now ? localDateTime(new Date(safeDefaultExpiry)) : ''
  const expiresAt = expiryOverride && expiryOverride.capabilityId === shareCapability?.id ? expiryOverride.value : defaultExpiresAt
  const createShare = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!document || !recipientId || !shareCapability || !fields.length) return
    setBusy('prepare'); setError('')
    const payload = { recipient_id: recipientId, document_version: document.version,
      projection_fields: fields, capability_id: shareCapability.id, read_limit: readLimit,
      expires_at: new Date(expiresAt).toISOString() }
    const fingerprint = JSON.stringify({ document_id: document.id, ...payload })
    const idempotencyKey = prepareRequest?.fingerprint === fingerprint ? prepareRequest.key : crypto.randomUUID()
    setPrepareRequest({ fingerprint, key: idempotencyKey })
    try {
      const prepared = await request<DocumentShareView>(`/api/v1/documents/${encodeURIComponent(document.id)}/shares`, token, {
        method: 'POST', body: JSON.stringify({ ...payload, idempotency_key: idempotencyKey }),
      })
      setPrepareRequest(null)
      await load(); onAction(`Share ${shortId(prepared.id)} prepared for review. Commit it only after confirming recipient, version, fields, and expiry.`)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not prepare document share.') }
    finally { setBusy('') }
  }
  const commitShare = async (share: DocumentShareView) => {
    setBusy(share.id); setError('')
    try {
      const result = await request<DocumentShareView>(`/api/v1/document-shares/${encodeURIComponent(share.id)}/commit`, token, { method: 'POST' })
      await load(); onAction(`Share committed for ${result.recipient_id}, pinned to document version ${result.document_version}.`)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not commit document share.') }
    finally { setBusy('') }
  }
  const revokeShare = async (share: DocumentShareView) => {
    setBusy(share.id); setError('')
    try {
      await request<DocumentShareView>(`/api/v1/document-shares/${encodeURIComponent(share.id)}/revoke`, token, { method: 'POST' })
      await load(); onAction(`Share ${shortId(share.id)} revoked; subsequent retrievals are denied.`)
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not revoke document share.') }
    finally { setBusy('') }
  }
  const retrieveShare = async (share: DocumentShareView) => {
    setBusy(share.id); setError('')
    const idempotencyKey = readKeys[share.id] ?? crypto.randomUUID()
    setReadKeys((current) => ({ ...current, [share.id]: idempotencyKey }))
    try {
      const result = await request<SharedReadView>(`/api/v1/document-shares/${encodeURIComponent(share.id)}/retrieve`, token, {
        method: 'POST', body: JSON.stringify({ idempotency_key: idempotencyKey }),
      })
      const [readKey, shareKey] = await Promise.all([
        request<{ algorithm: string; key_id: string; public_key: string }>(`/api/v1/capabilities/verification-keys/${result.receipt.key_id}`, token),
        request<{ algorithm: string; key_id: string; public_key: string }>(`/api/v1/capabilities/verification-keys/${result.share_receipt.key_id}`, token),
      ])
      const ok = await verifySharedReadEvidence(result, principal.id, readKey, shareKey)
      setReadKeys((current) => { const next = { ...current }; delete next[share.id]; return next })
      setLatestRead(result); setReadVerified(ok)
      await load(); onAction(ok ? 'Shared document version retrieved and its recipient-bound signature verified.' : 'Shared version retrieved, but its local signature verification failed.')
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Shared document retrieval failed.') }
    finally { setBusy('') }
  }
  const receiverShares = shares.filter((share) => share.recipient_id === principal.id)
  const ownShares = shares.filter((share) => share.principal_id === principal.id)
  return <>
    <section className="data-panel document-share-panel"><div className="data-panel-heading"><div><h2>Versioned document sharing</h2><p>Prepare, inspect, and commit a named-recipient share. Retrieval remains bound to this exact version and is revocable.</p></div><Share2 size={19} /></div>
      {error && <InlineError message={error} onRetry={() => void load()} />}
      {shareableDocuments.length > 0 && <form className="document-author-form" onSubmit={(event) => void createShare(event)}><div className="grant-form-grid"><label>Document version<select value={document?.id ?? ''} onChange={(event) => { setSelectedDocument(event.target.value); setFields([]) }}>{shareableDocuments.map((item) => <option key={item.id} value={item.id}>{item.title} · v{item.version}</option>)}</select></label><label>Named recipient<select required value={recipientId} onChange={(event) => setRecipientId(event.target.value)}><option value="">Select recipient</option>{agents.map((agent) => <option key={agent.id} value={agent.id}>{agent.name}</option>)}</select></label><label>Maximum retrievals<input type="number" min={1} max={1000} value={readLimit} onChange={(event) => setReadLimit(Number(event.target.value))} /></label><label>Expires at<input type="datetime-local" required value={expiresAt} onChange={(event) => { if (shareCapability) setExpiryOverride({ capabilityId: shareCapability.id, value: event.target.value }) }} /><span>Default stays within the selected grant's validity.</span></label></div>
        <fieldset className="document-field-choices"><legend>Fields approved for this recipient</legend>{document?.projection_fields?.length ? document.projection_fields.map((field) => <label key={field}><input type="checkbox" checked={fields.includes(field)} onChange={(event) => setFields((current) => event.target.checked ? [...current, field] : current.filter((item) => item !== field))} />{field}</label>) : <span>The owner has not exposed field-policy metadata for this resource.</span>}</fieldset>
        <p className="document-share-authority">Share authority {shareCapability ? `${shareCapability.available_minor} unit${shareCapability.available_minor === 1 ? '' : 's'} available · ${shortId(shareCapability.id)}` : 'unavailable'}. The commit step consumes one unit.</p>
        <button className="primary-button" disabled={busy === 'prepare' || !document || !recipientId || !fields.length || !shareCapability}>{busy === 'prepare' ? 'Preparing…' : 'Prepare share for review'}</button>
      </form>}
      {shareableDocuments.length === 0 && !loading && <div className="notice-band"><ShieldCheck size={16} /><span>An active, scoped document.share capability is required to prepare a share.</span></div>}
      <div className="document-share-columns">
        <div className="document-share-list"><h3>Shares you issued</h3>{loading ? <LoadingRows /> : ownShares.length ? ownShares.map((share) => <article className="document-share-card" key={share.id}><div><strong>{share.state === 'prepared' ? 'Prepared for' : 'Shared with'} {agents.find((agent) => agent.id === share.recipient_id)?.name ?? shortId(share.recipient_id)}</strong><span>{share.document_id} · v{share.document_version} · {share.projection_fields.join(', ')}</span><code>{share.read_count}/{share.read_limit} reads · expires {stamp(share.expires_at)}</code></div><div className="document-share-actions">{share.state === 'prepared' && <button className="secondary-button" disabled={Boolean(busy)} onClick={() => void commitShare(share)}>{busy === share.id ? 'Committing…' : 'Commit share'}</button>}{share.state === 'committed' && <button className="document-share-revoke" disabled={Boolean(busy)} onClick={() => void revokeShare(share)}>{busy === share.id ? 'Revoking…' : 'Revoke'}</button>}</div></article>) : <p className="document-share-empty">No shares issued yet.</p>}</div>
        <div className="document-share-list"><h3>Shared with you</h3>{loading ? <LoadingRows /> : receiverShares.length ? receiverShares.map((share) => <article className="document-share-card" key={share.id}><div><strong>{share.document_id} · version {share.document_version}</strong><span>From {agents.find((agent) => agent.id === share.principal_id)?.name ?? shortId(share.principal_id)} · fields: {share.projection_fields.join(', ')}</span><code>{share.state} · {share.read_count}/{share.read_limit} reads · expires {stamp(share.expires_at)}</code></div>{share.state === 'committed' && <button className="primary-button" disabled={Boolean(busy) || share.read_count >= share.read_limit} onClick={() => void retrieveShare(share)}>{busy === share.id ? 'Retrieving…' : 'Retrieve permitted version'}</button>}</article>) : <p className="document-share-empty">No active shares have been addressed to this identity.</p>}</div>
      </div>
    </section>
    {latestRead && <section className="data-panel disclosure-panel"><div className="data-panel-heading"><div><h2>{latestRead.title}</h2><p>Named-recipient projection from version {latestRead.document_version} · share {shortId(latestRead.share_id)}</p></div><span className={`receipt-verification ${readVerified ? 'verified' : 'unverified'}`}><ShieldCheck size={15} />{readVerified ? 'Both signatures verified' : 'Unverified signature'}</span></div><dl className="projection-grid">{Object.entries(latestRead.projection).map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{typeof value === 'string' ? value : JSON.stringify(value)}</dd></div>)}</dl><div className="receipt-signature"><span>Read {shortId(latestRead.receipt.id)} · Ed25519 key {latestRead.receipt.key_id.slice(0, 12)}</span><code>{latestRead.receipt.signature}</code></div><button className="secondary-button" onClick={() => { const blob = new Blob([JSON.stringify(latestRead, null, 2)], { type: 'application/json' }); const url = URL.createObjectURL(blob); const anchor = globalThis.document.createElement('a'); anchor.href = url; anchor.download = `secura-shared-read-${latestRead.receipt.id}.json`; anchor.click(); URL.revokeObjectURL(url) }}><FileText size={14} />Download signed share evidence</button></section>}
  </>
}

async function verifyDisclosureEvidence(disclosure: Disclosure, key: { algorithm: string; key_id: string; public_key: string }): Promise<boolean> {
  const receipt = disclosure.receipt
  if (key.algorithm !== 'Ed25519' || key.key_id !== receipt.key_id || !globalThis.crypto?.subtle) return false
  try {
    const claims = JSON.parse(receipt.claims) as { schema?: string; disclosure_id?: string; key_id?: string; document_id?: string; document_version?: number; released_fields?: string[]; projection_digest?: string }
    if (claims.schema !== 'secura.disclosure_receipt.v1' || claims.disclosure_id !== receipt.id || claims.key_id !== receipt.key_id || claims.document_id !== disclosure.id || claims.document_version !== disclosure.document_version) return false
    const fields = Object.keys(disclosure.projection).sort()
    if (JSON.stringify(fields) !== JSON.stringify(claims.released_fields)) return false
    const projectionBytes = new TextEncoder().encode(canonicalJson(disclosure.projection))
    const projectionDigest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', projectionBytes)), (byte) => byte.toString(16).padStart(2, '0')).join('')
    if (projectionDigest !== claims.projection_digest) return false
    const publicRaw = decodeBase64Url(key.public_key)
    const fingerprint = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', publicRaw)), (byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32)
    if (fingerprint !== receipt.key_id) return false
    const publicKey = await crypto.subtle.importKey('raw', publicRaw, { name: 'Ed25519' }, false, ['verify'])
    return crypto.subtle.verify({ name: 'Ed25519' }, publicKey, decodeBase64Url(receipt.signature), new TextEncoder().encode(receipt.claims))
  } catch { return false }
}

async function verifySharedReadEvidence(read: SharedReadView, recipientId: string, key: { algorithm: string; key_id: string; public_key: string }, shareKey: { algorithm: string; key_id: string; public_key: string }): Promise<boolean> {
  const receipt = read.receipt
  if (key.algorithm !== 'Ed25519' || key.key_id !== receipt.key_id || shareKey.algorithm !== 'Ed25519' || shareKey.key_id !== read.share_receipt.key_id || !globalThis.crypto?.subtle) return false
  try {
    const claims = JSON.parse(receipt.claims) as { schema?: string; read_id?: string; share_id?: string; principal_id?: string; document_id?: string; document_version?: number; content_digest?: string; grant_chain?: string[]; released_fields?: string[]; projection_digest?: string; key_id?: string }
    const shareClaims = JSON.parse(read.share_receipt.claims) as { schema?: string; share_id?: string; recipient_id?: string; document_id?: string; document_version?: number; content_digest?: string; capability_id?: string; projection_fields?: string[]; key_id?: string }
    if (claims.schema !== 'secura.document_share_read.v1' || claims.read_id !== receipt.id || claims.share_id !== read.share_id || claims.principal_id !== recipientId || claims.document_id !== read.id || claims.document_version !== read.document_version || claims.key_id !== receipt.key_id) return false
    if (shareClaims.schema !== 'secura.document_share_receipt.v1' || shareClaims.share_id !== read.share_id || shareClaims.recipient_id !== recipientId || shareClaims.document_id !== read.id || shareClaims.document_version !== read.document_version || shareClaims.content_digest !== claims.content_digest || shareClaims.key_id !== read.share_receipt.key_id || !Array.isArray(shareClaims.projection_fields) || !claims.released_fields?.every((field) => shareClaims.projection_fields?.includes(field)) || !claims.grant_chain?.length || claims.grant_chain[claims.grant_chain.length - 1] !== shareClaims.capability_id) return false
    const fields = Object.keys(read.projection).sort()
    if (JSON.stringify(fields) !== JSON.stringify(claims.released_fields)) return false
    const projectionBytes = new TextEncoder().encode(canonicalJson(read.projection))
    const projectionDigest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', projectionBytes)), (byte) => byte.toString(16).padStart(2, '0')).join('')
    if (projectionDigest !== claims.projection_digest) return false
    const publicRaw = decodeBase64Url(key.public_key)
    const fingerprint = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', publicRaw)), (byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32)
    if (fingerprint !== receipt.key_id) return false
    const publicKey = await crypto.subtle.importKey('raw', publicRaw, { name: 'Ed25519' }, false, ['verify'])
    const readValid = await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, decodeBase64Url(receipt.signature), new TextEncoder().encode(receipt.claims))
    const shareRaw = decodeBase64Url(shareKey.public_key)
    const shareFingerprint = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', shareRaw)), (byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32)
    if (shareFingerprint !== read.share_receipt.key_id) return false
    const sharePublicKey = await crypto.subtle.importKey('raw', shareRaw, { name: 'Ed25519' }, false, ['verify'])
    const shareValid = await crypto.subtle.verify({ name: 'Ed25519' }, sharePublicKey, decodeBase64Url(read.share_receipt.signature), new TextEncoder().encode(read.share_receipt.claims))
    return readValid && shareValid
  } catch { return false }
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>
    return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

function EvidencePage({ token, role, refreshKey, onAction }: { token: string; role: Role; refreshKey: number; onAction: (message: string) => void }) {
  const [status, setStatus] = useState<AuditStatus | null>(null)
  const [bundle, setBundle] = useState<AuditBundle | null>(null)
  const [verified, setVerified] = useState<boolean | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    setLoading(true); setError('')
    try {
      const current = await request<AuditStatus>('/api/v1/audit/status', token)
      setStatus(current)
      try {
        const exported = await request<AuditBundle>('/api/v1/audit/export', token)
        setBundle(exported)
        setVerified(await verifyAuditBundleBrowser(exported))
      } catch (problem) {
        if (!(problem instanceof Error) || problem.message !== 'CHECKPOINT_NOT_FOUND') throw problem
        setBundle(null); setVerified(null)
      }
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not load signed audit evidence.') }
    finally { setLoading(false) }
  }, [token])
  useEffect(() => scheduleEffectTask(() => { void load() }), [load, refreshKey])
  const checkpoint = async () => {
    setBusy(true); setError('')
    try {
      await request<AuditCheckpointView>('/api/v1/audit/checkpoints', token, { method: 'POST' })
      await load(); onAction('Audit-chain checkpoint signed; exported chain verified in this browser.')
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Checkpoint could not be signed.') }
    finally { setBusy(false) }
  }
  const download = () => {
    if (!bundle) return
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob); const anchor = document.createElement('a')
    anchor.href = url; anchor.download = `secura-audit-${bundle.checkpoint.tenant_id}-${bundle.checkpoint.sequence}.json`
    document.body.appendChild(anchor); anchor.click(); anchor.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return <>
    <PageHeading title="Evidence & audit" description="Review protected state transitions, sign a chain checkpoint, and export evidence for independent verification." action={<button className="secondary-button" onClick={() => void load()} disabled={loading}><RefreshCw size={15} />Refresh</button>} />
    {error && <InlineError message={error} onRetry={() => void load()} />}
    <section className="data-panel evidence-status-panel"><div className="data-panel-heading"><div><h2>Tenant audit chain</h2><p>Events are appended in the same transaction as the protected change they describe.</p></div><BadgeCheck size={19} /></div>
      {loading ? <LoadingRows /> : <div className="evidence-status-grid"><div><span>Chain events</span><strong>{status?.head_sequence ?? 0}</strong></div><div><span>Checkpointed through</span><strong>{status?.checkpoint_sequence ?? 0}</strong></div><div><span>Waiting for checkpoint</span><strong>{status?.uncheckpointed_events ?? 0}</strong></div><div><span>Export verification</span><strong className={verified === true ? 'evidence-good' : verified === false ? 'evidence-bad' : ''}>{verified === true ? 'Verified' : verified === false ? 'Invalid' : bundle ? 'Pending' : 'No checkpoint'}</strong></div></div>}
      <div className="evidence-actions">{role === 'admin' && <button className="primary-button" onClick={() => void checkpoint()} disabled={busy || loading || (status?.uncheckpointed_events ?? 0) === 0}>{busy ? 'Signing…' : 'Sign current checkpoint'}<ShieldCheck size={15} /></button>}{bundle && <button className="secondary-button" onClick={download}><FileText size={14} />Download verification bundle</button>}</div>
      <p className="evidence-note">A valid checkpoint detects edits to this exported event prefix. Keep the checkpoint and its public verification key outside the Secura database to detect replacement of the stored history.</p>
    </section>
    {bundle && <section className="data-panel"><div className="data-panel-heading"><div><h2>Recent protected transitions</h2><p>{bundle.events.length} event{bundle.events.length === 1 ? '' : 's'} · checkpoint {shortId(bundle.checkpoint.id)} · sequence {bundle.checkpoint.sequence}</p></div><span className={`receipt-verification ${verified ? 'verified' : 'unverified'}`}><ShieldCheck size={15} />{verified ? 'Chain and signature verified' : 'Verification failed'}</span></div>
      <div className="audit-event-list">{bundle.events.slice(-12).reverse().map((event) => <article className="audit-event-row" key={event.id}><span className="audit-event-sequence">{event.sequence}</span><div><strong>{event.event_type.replaceAll('.', ' ')}</strong><p>{shortId(event.object_ref)} · {event.actor_id ? shortId(event.actor_id) : 'system'} · {stamp(event.occurred_at)}</p></div><code>{event.event_digest.slice(0, 14)}…</code></article>)}</div>
    </section>}
  </>
}

async function verifyAuditBundleBrowser(bundle: AuditBundle): Promise<boolean> {
  if (!globalThis.crypto?.subtle || !bundle.events.length || !bundle.checkpoints.length) return false
  let previous = '0'.repeat(64)
  for (let index = 0; index < bundle.events.length; index += 1) {
    const event = bundle.events[index]
    if (event.sequence !== index + 1 || event.tenant_id !== bundle.checkpoint.tenant_id || event.previous_digest !== previous) return false
    const record = { schema: 'secura.audit_event.v1', id: event.id, tenant_id: event.tenant_id, sequence: event.sequence, actor_id: event.actor_id, event_type: event.event_type, object_ref: event.object_ref, payload: event.payload, occurred_at: event.occurred_at, previous_digest: previous }
    const bytes = new TextEncoder().encode(canonicalJson(record))
    previous = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (byte) => byte.toString(16).padStart(2, '0')).join('')
    if (event.event_digest !== previous) return false
  }
  let priorCheckpointDigest: string | null = null
  let priorSequence = 0
  const keyById = new Map(bundle.verification_keys.map((key) => [key.key_id, key]))
  for (const checkpoint of bundle.checkpoints) {
    if (checkpoint.tenant_id !== bundle.checkpoint.tenant_id || checkpoint.sequence <= priorSequence || checkpoint.sequence > bundle.events.length || checkpoint.previous_checkpoint_digest !== priorCheckpointDigest) return false
    if (bundle.events[checkpoint.sequence - 1]?.event_digest !== checkpoint.event_digest) return false
    const claims = JSON.parse(checkpoint.claims) as Record<string, unknown>
    if (canonicalJson(claims) !== checkpoint.claims || claims.schema !== 'secura.audit_checkpoint.v1' || claims.checkpoint_id !== checkpoint.id || claims.tenant_id !== checkpoint.tenant_id || claims.sequence !== checkpoint.sequence || claims.event_digest !== checkpoint.event_digest || claims.previous_checkpoint_digest !== checkpoint.previous_checkpoint_digest || claims.key_id !== checkpoint.key_id) return false
    const key = keyById.get(checkpoint.key_id)
    if (!key || !await verifyEd25519Evidence(checkpoint.id, checkpoint.key_id, checkpoint.claims, checkpoint.signature, key)) return false
    const link = new TextEncoder().encode(canonicalJson({ claims: checkpoint.claims, signature: checkpoint.signature }))
    priorCheckpointDigest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', link)), (byte) => byte.toString(16).padStart(2, '0')).join('')
    priorSequence = checkpoint.sequence
  }
  return bundle.checkpoint.id === bundle.checkpoints[bundle.checkpoints.length - 1].id && bundle.checkpoint.sequence === bundle.events.length && bundle.checkpoint.event_digest === previous
}

async function verifyEd25519Evidence(id: string, keyId: string, claims: string, signature: string, key: { algorithm: string; key_id: string; public_key: string }): Promise<boolean> {
  if (key.algorithm !== 'Ed25519' || key.key_id !== keyId) return false
  try {
    const raw = decodeBase64Url(key.public_key)
    const fingerprint = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', raw)), (byte) => byte.toString(16).padStart(2, '0')).join('').slice(0, 32)
    const parsed = JSON.parse(claims) as { checkpoint_id?: string; key_id?: string }
    if (fingerprint !== keyId || parsed.checkpoint_id !== id || parsed.key_id !== keyId) return false
    const publicKey = await crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify'])
    return crypto.subtle.verify({ name: 'Ed25519' }, publicKey, decodeBase64Url(signature), new TextEncoder().encode(claims))
  } catch { return false }
}

function CapabilitiesPage({ principal, token, refreshKey, onAction }: { principal: Principal; token: string; refreshKey: number; onAction: (message: string) => void }) {
  const now = useCurrentTime(30_000)
  const [grants, setGrants] = useState<Capability[]>([])
  const [agents, setAgents] = useState<AgentIdentity[]>([])
  const [parentId, setParentId] = useState('')
  const [subjectId, setSubjectId] = useState('')
  const [actionsText, setActionsText] = useState('invoice.pay')
  const [resourcesText, setResourcesText] = useState('invoice-001')
  const [limit, setLimit] = useState('25000')
  const [budgetUnit, setBudgetUnit] = useState<'USD_MINOR' | 'DOCUMENT_READ'>('USD_MINOR')
  const [expires, setExpires] = useState(() => localDateTime(new Date(Date.now() + 365 * 86400000)))
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    setLoading(true); setError('')
    try {
      const grantRows = await request<Capability[]>('/api/v1/capabilities', token)
      setGrants(grantRows)
      if (principal.role === 'agent' || principal.role === 'admin') {
        setAgents(await request<AgentIdentity[]>('/api/v1/principals/agents', token))
      }
      setParentId((current) => current || grantRows.find((grant) => grant.subject_id === principal.id && !grant.revoked_at)?.id || '')
      setSubjectId((current) => current || (principal.role === 'admin' ? grantRows.find((grant) => grant.subject_id !== principal.id)?.subject_id : '') || '')
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Could not load authority grants.') }
    finally { setLoading(false) }
  }, [principal.id, principal.role, token])
  useEffect(() => scheduleEffectTask(() => { void load() }), [load, refreshKey])
  const parent = grants.find((grant) => grant.id === parentId && grant.subject_id === principal.id && !grant.revoked_at)
  const delegatedAgents = agents.filter((agent) => agent.id !== principal.id)
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault(); if (busy) return
    const actionList = actionsText.split(',').map((value) => value.trim()).filter(Boolean)
    const resourceList = resourcesText.split(',').map((value) => value.trim()).filter(Boolean)
    setBusy(true); setError('')
    try {
      const unit = principal.role === 'admin' ? budgetUnit : (parent?.budget_unit ?? 'USD_MINOR')
      const body = JSON.stringify({ subject_id: subjectId, actions: actionList, resources: resourceList, limit_minor: unit === 'USD_MINOR' ? Math.round(Number(limit) * 100) : Number(limit), budget_unit: unit, expires_at: new Date(expires).toISOString() })
      const path = principal.role === 'admin' ? '/api/v1/capabilities' : `/api/v1/capabilities/${parentId}/delegate`
      await request<Capability>(path, token, { method: 'POST', body })
      onAction(principal.role === 'admin' ? 'Root authority grant issued and signed.' : 'Child authority grant issued with a reserved parent budget.')
      await load()
    } catch (problem) { setError(problem instanceof Error ? problem.message : 'Grant could not be created.') }
    finally { setBusy(false) }
  }
  const revoke = async (grant: Capability) => {
    setBusy(true); setError('')
    try { await request(`/api/v1/capabilities/${grant.id}/revoke`, token, { method: 'POST' }); onAction(`Grant ${shortId(grant.id)} revoked.`); await load() }
    catch (problem) { setError(problem instanceof Error ? problem.message : 'Grant could not be revoked.') }
    finally { setBusy(false) }
  }
  return <>
    <PageHeading title="Capability authority" description="Inspect signed grants, conserved spending limits, and revocation ancestry." action={<button className="secondary-button" onClick={() => void load()} disabled={loading}><RefreshCw size={15} />Refresh</button>} />
    <div className="authority-note"><GitBranch size={17} /><span>Delegation narrows action, resource, expiry, and spend. Child limits reserve parent authority when issued; committed use converts that reservation into spend throughout the chain.</span></div>
    {error && <InlineError message={error} onRetry={() => void load()} />}
    {principal.role === 'admin' && <form className="grant-form" onSubmit={(event) => void submit(event)}>
      <div className="panel-heading"><div><h2>Issue root authority</h2><p>Sign a scoped grant for an active agent in this tenant.</p></div><ShieldCheck size={18} /></div>
      <div className="grant-form-grid">
        <label>Agent<select value={subjectId} onChange={(event) => setSubjectId(event.target.value)} required><option value="">Select an agent</option>{agents.map((agent) => <option key={agent.id} value={agent.id}>{agent.name} · {shortId(agent.id)}</option>)}</select></label>
        <label>Budget unit<select value={budgetUnit} onChange={(event) => { const unit = event.target.value as 'USD_MINOR' | 'DOCUMENT_READ'; setBudgetUnit(unit); setLimit(unit === 'USD_MINOR' ? '25000' : '3'); setActionsText(unit === 'USD_MINOR' ? 'invoice.pay' : 'document.read'); setResourcesText(unit === 'USD_MINOR' ? 'invoice-001' : 'vendor-review-q4') }}><option value="USD_MINOR">USD payment amount</option><option value="DOCUMENT_READ">Document releases</option></select></label>
        <label>{budgetUnit === 'USD_MINOR' ? 'Limit (USD)' : 'Release count'}<input type="number" min="1" step={budgetUnit === 'USD_MINOR' ? '0.01' : '1'} value={limit} onChange={(event) => setLimit(event.target.value)} required /></label>
        <label>Action scope<input value={actionsText} onChange={(event) => setActionsText(event.target.value)} placeholder="invoice.pay" required /></label>
        <label>Resource IDs<input value={resourcesText} onChange={(event) => setResourcesText(event.target.value)} placeholder="invoice-001" required /></label>
        <label>Expires at<input type="datetime-local" value={expires} onChange={(event) => setExpires(event.target.value)} required /></label>
      </div>
      <button className="primary-button" disabled={busy || !subjectId}>{busy ? 'Issuing…' : 'Sign and issue grant'}<ArrowUpRight size={15} /></button>
    </form>}
    {principal.role === 'agent' && <form className="grant-form" onSubmit={(event) => void submit(event)}>
      <div className="panel-heading"><div><h2>Delegate bounded authority</h2><p>Spend is reserved from the selected parent grant at issuance.</p></div><GitBranch size={18} /></div>
      <div className="grant-form-grid">
        <label>Parent grant<select value={parentId} onChange={(event) => { setParentId(event.target.value); const next = grants.find((grant) => grant.id === event.target.value); if (next) { setActionsText(next.actions[0] ?? ''); setResourcesText(next.resources[0] === '*' ? '' : next.resources[0] ?? ''); setExpires(localDateTime(new Date(new Date(next.expires_at).getTime() - 60000))); setLimit(next.budget_unit === 'DOCUMENT_READ' ? '1' : '25000') } }} required><option value="">Select your grant</option>{grants.filter((grant) => grant.subject_id === principal.id && !grant.revoked_at).map((grant) => <option key={grant.id} value={grant.id}>{grant.actions.join(', ')} · {grant.budget_unit === 'USD_MINOR' ? money(grant.available_minor, 'USD') : `${grant.available_minor} releases`} available</option>)}</select></label>
        <label>Agent<select value={subjectId} onChange={(event) => setSubjectId(event.target.value)} required><option value="">Select an agent</option>{delegatedAgents.map((agent) => <option key={agent.id} value={agent.id}>{agent.name} · {shortId(agent.id)}</option>)}</select></label>
        <label>Limit ({parent?.budget_unit === 'DOCUMENT_READ' ? 'document releases' : 'USD'})<input type="number" min="1" step={parent?.budget_unit === 'DOCUMENT_READ' ? '1' : '0.01'} value={limit} onChange={(event) => setLimit(event.target.value)} required /></label>
        <label>Action scope<input value={actionsText} onChange={(event) => setActionsText(event.target.value)} required /></label>
        <label>Resource IDs<input value={resourcesText} onChange={(event) => setResourcesText(event.target.value)} placeholder="invoice-001" required /></label>
        <label>Expires at<input type="datetime-local" value={expires} onChange={(event) => setExpires(event.target.value)} required /></label>
      </div>
      <div className="grant-form-foot">Parent available: {parent ? (parent.budget_unit === 'USD_MINOR' ? money(parent.available_minor) : `${parent.available_minor} document releases`) : 'Select a grant'} · Scope entries accept comma separated values.</div>
      <button className="primary-button" disabled={busy || !parentId || !subjectId}>{busy ? 'Issuing…' : 'Sign and delegate authority'}<ArrowUpRight size={15} /></button>
    </form>}
    {principal.role === 'approver' && <div className="notice-band"><KeyRound size={16} /><span>Approvers can inspect the tenant’s signed authority, while only its subject, issuer, or an administrator may revoke a grant.</span></div>}
    <section className="grant-list-section"><div className="panel-heading"><div><h2>Grant ledger</h2><p>{loading ? 'Loading signed authority…' : `${grants.length} grant${grants.length === 1 ? '' : 's'} in view`}</p></div><span className="data-context"><ShieldCheck size={15} />Ed25519 signatures</span></div>
      {loading ? <LoadingRows /> : grants.length ? <div className="grant-list">{grants.map((grant) => {
        const revoked = Boolean(grant.revoked_at)
        const expired = new Date(grant.expires_at).getTime() <= now
        return <article className={`grant-card ${revoked || expired ? 'grant-inactive' : ''}`} key={grant.id}>
          <div className="grant-card-heading"><div><span className={`grant-state ${revoked ? 'revoked' : expired ? 'expired' : 'active'}`}>{revoked ? 'Revoked' : expired ? 'Expired' : 'Active'}</span><h3>{grant.actions.join(', ')}</h3><p>{grant.resources.join(', ')}</p></div><code>{shortId(grant.id)}</code></div>
          <div className="grant-meter"><div className="grant-meter-track"><span style={{ width: `${Math.min(100, grant.limit_minor ? grant.spent_minor / grant.limit_minor * 100 : 0)}%` }} /></div><div className="grant-meter-labels"><span>{grant.budget_unit === 'USD_MINOR' ? money(grant.spent_minor) : grant.spent_minor} spent</span><span>{grant.budget_unit === 'USD_MINOR' ? money(grant.available_minor) : grant.available_minor} available</span><span>{grant.budget_unit === 'USD_MINOR' ? money(grant.limit_minor) : grant.limit_minor} total</span></div></div>
          <div className="grant-meta"><span>{grant.parent_id ? `Child of ${shortId(grant.parent_id)}` : 'Root grant'}</span><span>Expires {stamp(grant.expires_at)}</span><span>Key {grant.key_id.slice(0, 10)}</span></div>
          <div className="grant-signature"><span>Signed claim</span><code>{grant.signature.slice(0, 34)}…</code></div>
          {!revoked && (principal.role === 'admin' || grant.issuer_id === principal.id || grant.subject_id === principal.id) && <button className="grant-revoke" disabled={busy} onClick={() => void revoke(grant)}><X size={14} />Revoke grant</button>}
        </article>
      })}</div> : <div className="data-panel grant-empty"><ShieldCheck size={24} /><strong>No grants in view</strong><p>Root authority must be issued by a workspace administrator before an agent can prepare protected operations.</p></div>}
    </section>
    <div className="authority-footnote">Signed claims are public verification evidence. Revocation and usage counters are mutable server state and are rechecked at protected commit.</div>
  </>
}

function localDateTime(value: Date) {
  const local = new Date(value.getTime() - value.getTimezoneOffset() * 60000)
  return local.toISOString().slice(0, 16)
}

function IntegrationsPage({ token, refreshKey }: { token: string; refreshKey: number }) {
  const [catalog, setCatalog] = useState<IntegrationCatalog | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    request<IntegrationCatalog>('/api/v1/integrations/profiles', token).then(setCatalog).catch((problem) => setError(problem instanceof Error ? problem.message : 'Could not load integration profiles.'))
  }, [token, refreshKey])
  return <>
    <PageHeading title="Integrations" description="Connect through NLIP and see exactly what security guarantees each resource path provides." />
    {error && <InlineError message={error} onRetry={() => window.location.reload()} />}
    {catalog && <>
      <section className="integration-hero"><div className="integration-hero-icon"><Activity size={21} /></div><div><span className="eyebrow">PROTOCOL ENDPOINT</span><h2>NLIP session adapter</h2><p>Official NLIP server session routed through the same Secura kernel as the operator API.</p></div><code>{catalog.nlip_endpoint}</code></section>
      <section className="integration-operation">
        <div className="panel-heading"><div><span className="eyebrow">REGISTERED OPERATION</span><h2>{catalog.operations[0]?.operation}</h2></div><span className="assurance-chip">{catalog.operations[0]?.profile.replaceAll('_', ' ')}</span></div>
        <p className="integration-description">This operation uses the native local payment workflow. The profile is supplied by the backend discovery response.</p>
        <div className="integration-columns"><div><h3>Enforced in this slice</h3><ul>{catalog.operations[0]?.guarantees.map((item) => <li key={item}><CheckCircle2 size={15} />{humanize(item)}</li>)}</ul></div><div><h3>Known limits</h3><ul>{catalog.operations[0]?.limitations.map((item) => <li key={item}><CircleHelp size={15} />{humanize(item)}</li>)}</ul></div></div>
      </section>
      <div className="profile-grid">{Object.entries(catalog.profiles).map(([name, profile]) => <article className="profile-card" key={name}><div className="profile-card-top"><ShieldCheck size={17} /><span>{name.replaceAll('_', ' ')}</span></div><p>{profile.description}</p><small>Atomicity: {profile.atomicity.replaceAll('_', ' ')}{profile.remote_side_effects === null ? '' : ` · Remote effects: ${profile.remote_side_effects ? 'yes' : 'no'}`}</small></article>)}</div>
    </>}
  </>
}

function humanize(value: string) { return value.replaceAll('_', ' ').replace(/^./, (character) => character.toUpperCase()) }

function StatBlock({ label, value, detail, icon, accent, onClick }: { label: string; value: ReactNode; detail: string; icon: ReactNode; accent: string; onClick: () => void }) {
  return <button className="stat-block" onClick={onClick}><span className={`stat-icon ${accent}`}>{icon}</span><span className="stat-label">{label}</span><strong>{value}</strong><small>{detail}<ArrowUpRight size={13} /></small></button>
}
function StatusLabel({ state, large = false }: { state: string; large?: boolean }) {
  const label = state === 'awaiting_approval' ? 'Awaiting approval' : state === 'authorized' ? 'Authorized' : state === 'committed' ? 'Committed' : state === 'denied' ? 'Denied' : state === 'settled' ? 'Settled' : state === 'reversed' ? 'Reversed' : state === 'unsettled' ? 'Open' : state
  const resolved = state === 'reversed' ? 'reversed' : state
  return <span className={`status-label status-${resolved} ${large ? 'status-large' : ''}`}><span />{label}</span>
}
function DetailRow({ label, value, strong = false, mono = false }: { label: string; value: string; strong?: boolean; mono?: boolean }) {
  return <div className="detail-row"><span>{label}</span><strong className={`${strong ? 'value-strong' : ''} ${mono ? 'mono-value' : ''}`}>{value}</strong></div>
}
function TimelineItem({ icon, title, detail, time, active = false }: { icon: ReactNode; title: string; detail: string; time: string; active?: boolean }) {
  return <div className={`timeline-item ${active ? 'timeline-active' : ''}`}><span className="timeline-marker">{icon}</span><div><strong>{title}</strong><span>{detail}</span><time>{time}</time></div></div>
}
function LoadingRows() { return <div className="loading-rows" aria-label="Loading"><span /><span /><span /></div> }
function EmptyInline({ icon, title, detail }: { icon: ReactNode; title: string; detail: string }) { return <div className="empty-inline">{icon}<strong>{title}</strong><span>{detail}</span></div> }
function EmptyQueue({ hasItems }: { hasItems: boolean }) { return <EmptyInline icon={<CheckCircle2 />} title={hasItems ? 'No matching requests' : 'Your inbox is clear'} detail={hasItems ? 'Try a different search term.' : 'There are no pending operations for this workspace.'} /> }
function InlineError({ message, onRetry }: { message: string; onRetry: () => void }) { return <div className="inline-error" role="alert"><span>{message}</span><button onClick={onRetry}>Try again</button></div> }

export default App
