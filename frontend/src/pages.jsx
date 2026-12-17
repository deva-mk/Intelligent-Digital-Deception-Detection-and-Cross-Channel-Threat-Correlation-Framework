import React, { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useNavigate, useSearchParams } from 'react-router-dom'
import cytoscape from 'cytoscape'
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend,
  Line, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis
} from 'recharts'
import {
  Activity, AlertOctagon, AlertTriangle, ArrowUp, Building2, Check, CheckCircle2,
  ClipboardCheck, Copy, Download, Edit3, Eye, FileText, Filter, Globe2,
  Image as ImageIcon, Info, LoaderCircle, LockKeyhole, Maximize2, QrCode,
  RefreshCw, Search, ShieldAlert, ShieldCheck, Upload, UserRound, Users, X,
  ZoomIn, ZoomOut
} from 'lucide-react'
import jsQR from 'jsqr'
import api, { downloadReport } from './services/api'

function defangValue(raw) {
  return String(raw || '')
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]')
}

function DefangedIndicator({ type, value }) {
  const [copied, setCopied] = useState(false)
  const display = type === 'url' || type === 'domain' ? defangValue(value) : String(value)

  const copyRaw = () => {
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(display).catch(() => {})
    }
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1400)
  }

  return (
    <span className="defang-chip" title={`Original: ${value}`}>
      <span>{String(type || '').toUpperCase()}: {display}</span>
      <button
        type="button"
        className={`defang-copy-btn ${copied ? 'copied' : ''}`}
        aria-label={`Copy defanged ${type} indicator`}
        onClick={copyRaw}
      >
        {copied ? <Check size={13} /> : <Copy size={13} />}
      </button>
    </span>
  )
}

function SkeletonBlock({ rows = 3 }) {
  return (
    <div className="skeleton-stack" aria-busy="true" aria-label="Loading intelligence">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className={`skeleton-line ${i === 0 ? 'tall' : i === rows - 1 ? 'short' : ''}`} />
      ))}
    </div>
  )
}

function KillChainScrubber({ result }) {
  const steps = [
    { label: '1. Ingestion', done: true },
    { label: '2. IOC Extraction', done: true },
    { label: '3. ML & Lexical', done: Boolean(result?.evidence_records?.length) },
    { label: '4. Threat Intel & Brand', done: Boolean(result?.feed_matches?.length || result?.indicators?.length) },
    { label: '5. Correlation & Verdict', active: true },
  ]
  return (
    <div className="killchain-bar" aria-label="Analysis phase tracker">
      {steps.map(step => (
        <div key={step.label} className={`killchain-step ${step.active ? 'active' : step.done ? 'done' : ''}`}>
          {step.active ? <ShieldAlert size={13} /> : <CheckCircle2 size={13} />}
          <span>{step.label}</span>
        </div>
      ))}
    </div>
  )
}

export function LoginPage() {
  const navigate = useNavigate()
  const [mode, setMode] = useState('login')
  const [form, setForm] = useState({ name: '', email: '', password: '' })
  const [error, setError] = useState('')
  const [errorStatus, setErrorStatus] = useState(null)
  const [busy, setBusy] = useState(false)

  const submitLocal = async (e) => {
    e.preventDefault()
    setError('')
    setErrorStatus(null)
    const trimmedEmail = form.email.trim()
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      setError('Enter a valid email address.')
      return
    }
    if (form.password.length < 8 && mode === 'register') {
      setError('Password must be at least 8 characters.')
      return
    }
    setBusy(true)
    try {
      const endpoint = mode === 'login' ? '/api/auth/login' : '/api/auth/register'
      const payload = mode === 'login'
        ? { email: trimmedEmail, password: form.password }
        : { name: form.name.trim(), email: trimmedEmail, password: form.password }
      const { data } = await api.post(endpoint, payload)
      localStorage.setItem('scamnex_token', data.access_token)
      localStorage.setItem('scamnex_user', JSON.stringify(data.user))
      navigate('/dashboard')
    } catch (err) {
      setErrorStatus(err.response?.status || null)
      setError(err.response?.data?.detail || 'Unable to connect to the SCAMNEX API.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-page">
      <div className="login-visual">
        <svg className="login-streak" viewBox="0 0 900 700" preserveAspectRatio="none" aria-hidden="true">
          <defs>
            <linearGradient id="emberRibbon" x1="0%" y1="65%" x2="100%" y2="30%">
              <stop offset="0%" stopColor="#00E676" stopOpacity="0" />
              <stop offset="35%" stopColor="#00E676" stopOpacity="0.85" />
              <stop offset="70%" stopColor="#00C853" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#00E676" stopOpacity="0" />
            </linearGradient>
          </defs>
          <path className="ribbon-glow" d="M -40 500 C 210 420, 420 260, 940 310" fill="none" stroke="url(#emberRibbon)" strokeWidth="4" />
          <path className="ribbon-glow" d="M -40 535 C 240 465, 470 305, 940 335" fill="none" stroke="url(#emberRibbon)" strokeWidth="1.8" opacity="0.6" />
          <circle className="spark" cx="190" cy="430" r="2.2" fill="#69F0AE" />
          <circle className="spark" cx="315" cy="365" r="1.8" fill="#00E676" />
          <circle className="spark" cx="465" cy="305" r="2.6" fill="#00C853" />
          <circle className="spark" cx="620" cy="285" r="1.9" fill="#00E676" />
          <circle className="spark" cx="760" cy="315" r="2.4" fill="#69F0AE" />
          <circle className="spark" cx="270" cy="215" r="1.5" fill="#00E676" />
          <circle className="spark" cx="550" cy="445" r="1.7" fill="#00C853" />
        </svg>
        <div className="login-brand"><ShieldCheck size={28} /><b>SCAMNEX</b></div>
        <div>
          <p className="eyebrow">INTELLIGENT DIGITAL DECEPTION FRAMEWORK</p>
          <h1>Detect deception.<br /><span>Correlate every channel.</span></h1>
          <p>
            Explainable URL, SMS/Email, Tamil-English code-mixed, and brand impersonation
            intelligence with live threat feeds and cross-channel campaign graphs.
          </p>
        </div>
        <div className="login-metrics">
          <div><strong>Cross-channel</strong><span>Correlation</span></div>
          <div><strong>Explainable</strong><span>Risk Scoring</span></div>
          <div><strong>Evidence</strong><span>Grounded</span></div>
        </div>
      </div>
      <div className="login-card-wrap">
        <form className="login-card" onSubmit={submitLocal}>
          <div className="login-icon"><LockKeyhole size={22} /></div>
          <h2>{mode === 'login' ? 'Welcome back' : 'Create analyst account'}</h2>
          <p>{mode === 'login' ? 'Sign in to your intelligence workspace.' : 'Register a private organization workspace.'}</p>
          {mode === 'register' && (
            <label>Full name
              <input required minLength="2" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} placeholder="Alex Morgan" />
            </label>
          )}
          <label>Email address
            <input required type="email" value={form.email} onChange={e => setForm({ ...form, email: e.target.value })} placeholder="analyst@scamnex.local" />
          </label>
          <label>Password
            <input required minLength="8" type="password" value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} placeholder="••••••••" />
          </label>
          {error && (
            <div className="form-error" role="alert">
              <span>{error}</span>
              {mode === 'register' && errorStatus === 409 && (
                <button
                  type="button"
                  className="inline-link-btn"
                  onClick={() => { setMode('login'); setError(''); setErrorStatus(null) }}
                >
                  Sign in with this email instead
                </button>
              )}
            </div>
          )}
          <button className="primary-btn" disabled={busy}>
            {busy ? <LoaderCircle className="spin" size={17} /> : <ShieldCheck size={17} />}
            {mode === 'login' ? 'Sign in securely' : 'Create account'}
          </button>
          <button type="button" className="text-btn" onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setError(''); setErrorStatus(null) }}>
            {mode === 'login' ? 'New analyst? Create account' : 'Already registered? Sign in'}
          </button>
        </form>
      </div>
    </div>
  )
}

function PageHead({ eyebrow, title, subtitle, action }) {
  return (
    <div className="page-head">
      <div>
        <p className="eyebrow">{eyebrow}</p>
        <h1>{title}</h1>
        {subtitle && <p>{subtitle}</p>}
      </div>
      {action}
    </div>
  )
}

function StatusBadge({ value }) {
  const raw = String(value || 'Unknown')
  const cls = raw.toLowerCase().replace(/[^a-z0-9]+/g, '-')

  let Icon = Info
  let code = ''
  if (['critical', 'known-malicious', 'confirmed-malicious', 'error'].includes(cls)) {
    Icon = AlertOctagon
    code = cls === 'critical' ? 'CRIT' : ''
  } else if (['high', 'suspicious', 'rate-limited'].includes(cls)) {
    Icon = ShieldAlert
    code = cls === 'high' ? 'HIGH' : ''
  } else if (['medium', 'insufficient-evidence', 'alert', 'needs-api-configuration', 'needs-phishtank-api-key'].includes(cls)) {
    Icon = AlertTriangle
    code = cls === 'medium' ? 'MED' : ''
  } else if (['approved', 'configured', 'operational', 'confirmed-legitimate', 'likely-legitimate', 'no-alert', 'monitored'].includes(cls)) {
    Icon = CheckCircle2
    code = cls === 'likely-legitimate' ? 'SAFE' : ''
  } else if (cls === 'low') {
    Icon = Info
    code = 'LOW'
  }

  return (
    <span className={`status-badge ${cls}`}>
      <Icon size={12} aria-hidden="true" />
      {code && <span className="sev-code">{code}</span>}
      <span>{raw}</span>
    </span>
  )
}

function RiskMeter({ score = 0, category = 'Low' }) {
  const pct = Math.max(0, Math.min(100, Number(score) || 0))
  const cls = String(category || 'Low').toLowerCase()
  return (
    <div className="risk-meter-wrap">
      <div className="risk-meter-head">
        <span>Risk Score</span>
        <strong>{pct}/100 · {category}</strong>
      </div>
      <div className="risk-meter-track">
        <div className={`risk-meter-fill ${cls}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  )
}

function requestReportDownload(analysisId) {
  downloadReport(analysisId).catch(error => {
    window.alert(error.response?.data?.detail || error.message || 'PDF report could not be downloaded.')
  })
}

function AnimatedNumber({ value }) {
  const target = Number(value) || 0
  const [displayValue, setDisplayValue] = useState(target)
  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      setDisplayValue(target)
      return undefined
    }
    let frame
    let startedAt
    const duration = 180
    const animate = timestamp => {
      if (startedAt === undefined) startedAt = timestamp
      const progress = Math.min((timestamp - startedAt) / duration, 1)
      const eased = 1 - (1 - progress) ** 3
      setDisplayValue(Math.round(target * eased))
      if (progress < 1) frame = requestAnimationFrame(animate)
    }
    frame = requestAnimationFrame(animate)
    return () => cancelAnimationFrame(frame)
  }, [target])
  return <span key={target} className="odometer-roll">{new Intl.NumberFormat().format(displayValue)}</span>
}

function EnrichmentDrawer({ item, onClose }) {
  if (!item) return null
  return createPortal(
    <div className="modal-backdrop drawer-host" onClick={onClose}>
      <div className="modal-card drawer-slide" onClick={e => e.stopPropagation()} role="dialog" aria-label="Investigation enrichment drawer">
        <div className="modal-head">
          <div>
            <p className="eyebrow">Investigation Detail</p>
            <h3>SCX-{String(item.id).padStart(6, '0')} · {item.result_category}</h3>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close drawer"><X size={16} /></button>
        </div>
        <div className="modal-body">
          <RiskMeter score={item.risk_score} category={item.risk_category} />
          <p className="mono">{item.submitted_content}</p>
          <p>
            <strong>Threat probability:</strong> {Math.round((item.threat_probability || 0) * 100)}% ·{' '}
            <strong>Evidence confidence:</strong> {Math.round((item.model_confidence || 0) * 100)}%
          </p>
          {item.explanation && <p>{item.explanation}</p>}
          {item.indicators?.length > 0 && (
            <>
              <h4>Defanged IOCs (One-Click Copy)</h4>
              <div className="chip-row">
                {item.indicators.map((ind, idx) => (
                  <DefangedIndicator key={`${ind.type}-${idx}`} type={ind.type} value={ind.value} />
                ))}
              </div>
            </>
          )}
          <h4>Reasons</h4>
          <ul>{(item.reasons || '').split(' | ').filter(Boolean).map((x, i) => <li key={i}>{x}</li>)}</ul>
          <a
            className="secondary-btn"
            href={`${api.defaults.baseURL}/api/reports/${item.id}.pdf`}
            onClick={event => { event.preventDefault(); requestReportDownload(item.id) }}
          >
            <Download size={15} /> Download PDF
          </a>
        </div>
      </div>
    </div>,
    document.body
  )
}

export function Dashboard() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [seeding, setSeeding] = useState(false)
  const [error, setError] = useState('')
  const [scrolledDown, setScrolledDown] = useState(false)
  const [drawerItem, setDrawerItem] = useState(null)
  const navigate = useNavigate()

  const load = () => {
    setLoading(true)
    setError('')
    api.get('/api/dashboard')
      .then(r => setData(r.data))
      .catch(e => setError(e.response?.data?.detail || e.message || 'Unable to load dashboard telemetry.'))
      .finally(() => setLoading(false))
  }

  const loadSampleCampaign = async () => {
    if (seeding) return
    setSeeding(true)
    setError('')
    const samples = [
      { analysis_type: 'url', content: 'http://sbi-kyc-update.tk/verify?id=4491' },
      { analysis_type: 'message', content: 'URGENT: Ungal SBI account block aagum. Immediate-ah verify pannunga http://sbi-kyc-update.tk/verify' },
      { analysis_type: 'message', content: 'PayPal Security Alert: Unusual login detected. Confirm billing details at https://paypa1-secure-check.top/login' },
      { analysis_type: 'url', content: 'https://paypa1-secure-check.top/auth' },
      { analysis_type: 'message', content: 'Hi team, quarterly architecture review notes are posted in our internal workspace.' },
    ]
    try {
      for (const sample of samples) {
        await api.post('/api/analyze', sample)
      }
      load()
    } catch (e) {
      setError(e.response?.data?.detail || e.message || 'Unable to load sample threat campaign.')
    } finally {
      setSeeding(false)
    }
  }

  useEffect(() => { load() }, [])
  useEffect(() => {
    const onScroll = () => setScrolledDown(window.scrollY > 240)
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => window.removeEventListener('scroll', onScroll)
  }, [])

  // Electric Emerald baseline + high-contrast threat colors
  const pieColors = {
    'Suspicious': '#F59E0B',
    'Known malicious': '#FF3B30',
    'Likely legitimate': '#00E676',
    'Insufficient evidence': '#69F0AE',
  }
  const distribution = (data?.threat_distribution || []).filter(item => item.value > 0)
  const urgentCount = (data?.critical_incidents ?? 0) + (data?.awaiting_review ?? 0)

  return (
    <>
      {scrolledDown && urgentCount > 0 && (
        <button
          type="button"
          className="floating-alert-pill"
          onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
        >
          <AlertOctagon size={14} /> {data?.critical_incidents ?? 0} Critical · {data?.awaiting_review ?? 0} Pending <ArrowUp size={14} />
        </button>
      )}
      <PageHead
        eyebrow="Security Operations Center"
        title="Threat Operations"
        subtitle="Real-time deception telemetry derived strictly from persisted organization investigations."
        action={
          <div className="head-actions">
            {!loading && data && data.total === 0 && (
              <button type="button" className="secondary-btn" onClick={loadSampleCampaign} disabled={seeding}>
                {seeding ? <LoaderCircle size={15} className="spin" /> : <Activity size={15} />}
                {seeding ? 'Populating…' : 'Load Sample Threat Campaign'}
              </button>
            )}
            <button type="button" className="secondary-btn" onClick={load} disabled={loading || seeding}>
              <RefreshCw size={15} className={loading ? 'spin' : ''} /> Refresh
            </button>
            <button type="button" className="primary-btn" onClick={() => navigate('/analysis')}>
              <ShieldAlert size={15} /> New Analysis
            </button>
          </div>
        }
      />
      {error && <div className="form-error">{error}</div>}
      <div className="metric-grid six-up">
        {[
          ['Total analyses', data?.total ?? 0, 'All submissions', 'tone-0'],
          ['Threats detected', data?.threats_detected ?? ((data?.known_malicious ?? 0) + (data?.suspicious ?? 0)), 'Malicious + suspicious', 'tone-danger'],
          ['Safe submissions', data?.safe_submissions ?? 0, 'Likely legitimate', 'tone-safe'],
          ['Critical incidents', data?.critical_incidents ?? 0, 'Risk score >= 75 / feed hit', 'tone-critical'],
          ['Correlated campaigns', data?.campaigns ?? 0, 'Cross-channel clusters', 'tone-1'],
          ['Awaiting review', data?.awaiting_review ?? 0, 'Analyst queue', 'tone-2'],
        ].map(([label, value, note, tone]) => (
          <div className="metric-card" key={label}>
            <div className={`metric-icon ${tone}`}><Activity size={18} /></div>
            <div>
              <span>{label}</span>
              <strong>{loading && !data ? '—' : <AnimatedNumber value={value} />}</strong>
              <small>{note}</small>
            </div>
          </div>
        ))}
      </div>

      <div className="dashboard-grid">
        <section className="panel chart-panel">
          <div className="panel-head"><div><span>Threat trends</span><small>Baseline traffic (emerald) vs threat spikes (alert red)</small></div></div>
          <div className="chart-wrap">
            {loading && !data ? <SkeletonBlock rows={4} /> : data?.threat_trends?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.threat_trends} syncId="soc-trends">
                  <CartesianGrid stroke="rgba(163, 191, 176, 0.16)" strokeDasharray="4 4" />
                  <XAxis dataKey="date" stroke="#6C897B" fontSize={11} />
                  <YAxis allowDecimals={false} stroke="#6C897B" fontSize={11} />
                  <Tooltip cursor={{ stroke: '#00E676', strokeWidth: 1, strokeDasharray: '4 4' }} />
                  <Legend />
                  <Line type="monotone" dataKey="total" name="Baseline Total" stroke="#00E676" strokeWidth={2.5} dot={{ r: 3 }} />
                  <Area type="monotone" dataKey="safe" name="Safe" stroke="#00C853" fill="#00C853" fillOpacity={0.14} strokeWidth={2} />
                  <Area type="monotone" dataKey="threats" name="Threat Spikes" stroke="#FF3B30" fill="#FF3B30" fillOpacity={0.22} strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">Submit investigations to populate threat trend telemetry.</div>}
          </div>
        </section>

        <section className="panel chart-panel">
          <div className="panel-head"><div><span>Detection distribution</span><small>Evidence-aware verdict breakdown</small></div></div>
          <div className="chart-wrap">
            {loading && !data ? <SkeletonBlock rows={4} /> : distribution.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={data?.threat_distribution || []} dataKey="value" nameKey="name" innerRadius={52} outerRadius={78} paddingAngle={3}>
                    {(data?.threat_distribution || []).map((entry, i) => (
                      <Cell key={i} fill={pieColors[entry.name] || '#38BDF8'} />
                    ))}
                  </Pie>
                  <Tooltip />
                  <Legend />
                </PieChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">No verdicts recorded yet.</div>}
          </div>
        </section>

        <section className="panel chart-panel">
          <div className="panel-head"><div><span>Cross-channel threat activity</span><small>Baseline submissions vs threat spikes by channel</small></div></div>
          <div className="chart-wrap">
            {loading && !data ? <SkeletonBlock rows={4} /> : data?.cross_channel_activity?.length ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.cross_channel_activity}>
                  <CartesianGrid stroke="rgba(163, 191, 176, 0.16)" strokeDasharray="4 4" />
                  <XAxis dataKey="channel" stroke="#6C897B" fontSize={11} />
                  <YAxis allowDecimals={false} stroke="#6C897B" fontSize={11} />
                  <Tooltip cursor={{ fill: 'rgba(0, 230, 118, 0.08)' }} />
                  <Legend />
                  <Bar dataKey="count" name="Baseline Total" fill="#00E676" radius={[5, 5, 0, 0]} />
                  <Bar dataKey="threats" name="Threats" fill="#FF3B30" radius={[5, 5, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : <div className="chart-empty">No channel activity recorded yet.</div>}
          </div>
        </section>

        <section className="panel chart-panel">
          <div className="panel-head"><div><span>Threat intelligence status</span><small>Live connector health &amp; recent feed lookups</small></div></div>
          {loading && !data ? <SkeletonBlock rows={4} /> : (
            <div className="feed-status-body">
              {(data?.feed_status || []).map(feed => (
                <div className="feed-status-row" key={feed.name}>
                  <div>
                    <strong>{feed.name}</strong>
                    <small>{feed.last_checked ? `Last check: ${new Date(feed.last_checked).toLocaleString()}` : 'Awaiting first URL lookup'}</small>
                  </div>
                  <StatusBadge value={feed.configured ? feed.last_status : 'Needs API configuration'} />
                </div>
              ))}
              <div className="feed-recent-list">
                {(data?.feed_matches || []).slice(0, 3).map((m, idx) => (
                  <div className="feed-recent-item" key={`${m.source}-${idx}`}>
                    <span className="mono">{m.source}: {defangValue(m.indicator).slice(0, 42)}</span>
                    <StatusBadge value={m.status} />
                  </div>
                ))}
                {!data?.feed_matches?.length && <p className="muted-note">External feed lookups appear here as URLs are analyzed.</p>}
              </div>
            </div>
          )}
        </section>

        <section className="panel recent-panel">
          <div className="panel-head"><div><span>Recent incidents</span><small>Click inspect to open the slide-over enrichment drawer</small></div></div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Incident ID</th><th>Channel</th><th>Submitted content</th><th>Verdict</th><th>Risk Score</th><th>Status</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {(data?.recent || []).map((r, idx) => (
                  <tr key={r.id} className={idx === 0 ? 'fresh-row' : ''}>
                    <td>SCX-{String(r.id).padStart(6, '0')}</td>
                    <td><span className="chip">{r.analysis_type}</span></td>
                    <td className="mono">{r.submitted_content.slice(0, 56)}{r.submitted_content.length > 56 ? '…' : ''}</td>
                    <td><StatusBadge value={r.result_category} /></td>
                    <td><strong>{r.risk_score ?? 0}/100</strong> <StatusBadge value={r.risk_category} /></td>
                    <td>{r.reviewer_status}</td>
                    <td className="action-cell">
                      <button type="button" className="icon-inline-btn" title="Open enrichment drawer" onClick={() => setDrawerItem(r)}><Eye size={15} /></button>
                      <a className="table-link" href={`${api.defaults.baseURL}/api/reports/${r.id}.pdf`} aria-label={`Download report for investigation ${r.id}`} onClick={event => { event.preventDefault(); requestReportDownload(r.id) }}>
                        <Download size={15} />
                      </a>
                    </td>
                  </tr>
                ))}
                {loading && !data && <tr><td colSpan="7"><SkeletonBlock rows={3} /></td></tr>}
                {!loading && !data?.recent?.length && (
                  <tr>
                    <td colSpan="7" className="empty">
                      <div className="empty-inline-cta">
                        <span>No investigations yet. Run an analysis or load a realistic correlated threat campaign to populate live SOC telemetry.</span>
                        <button type="button" className="secondary-btn" onClick={loadSampleCampaign} disabled={seeding}>
                          {seeding ? <LoaderCircle size={15} className="spin" /> : <Activity size={15} />}
                          {seeding ? 'Populating…' : 'Load Sample Threat Campaign'}
                        </button>
                      </div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
      <EnrichmentDrawer item={drawerItem} onClose={() => setDrawerItem(null)} />
    </>
  )
}

export function AnalysisWorkspace({ defaultType = 'combined' }) {
  const [type, setType] = useState(defaultType)
  const [content, setContent] = useState('')
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [imagePreview, setImagePreview] = useState('')
  const [imageKind, setImageKind] = useState('')
  const [imageMode, setImageMode] = useState(defaultType === 'url' ? 'qr' : 'screenshot')
  const [imageName, setImageName] = useState('')
  const [imageStatus, setImageStatus] = useState('')

  useEffect(() => () => { if (imagePreview) URL.revokeObjectURL(imagePreview) }, [imagePreview])

  const analyzeImageText = async (text, kind, filename, analysisType) => {
    if (text.length > 10000) {
      setError('Image-derived text exceeds the 10,000 character analysis limit. Shorten it before submitting.')
      return
    }
    setContent(text); setImageKind(kind); setImageName(filename); setError(''); setBusy(true)
    try {
      const { data } = await api.post('/api/analyze', {
        content: text,
        analysis_type: analysisType,
        evidence_metadata: { kind, filename },
      })
      setResult(data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Image-derived analysis could not be completed.')
    } finally {
      setBusy(false)
    }
  }

  const uploadImage = async event => {
    const file = event.target.files?.[0]
    if (!file) return
    event.target.value = ''
    if (!['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/bmp'].includes(file.type)) {
      setError('Choose a PNG, JPEG, WebP, GIF or BMP image. SVG and other active formats are not accepted.')
      return
    }
    if (file.size > 10 * 1024 * 1024) {
      setError('Images must be 10 MB or smaller.')
      return
    }
    if (imagePreview) URL.revokeObjectURL(imagePreview)
    const preview = URL.createObjectURL(file)
    setImagePreview(preview); setImageName(file.name); setImageKind(imageMode === 'qr' ? 'qr_image' : 'screenshot')
    setContent(''); setError(''); setResult(null)
    const image = new window.Image()
    image.src = preview
    try {
      await image.decode()
      if (image.naturalWidth * image.naturalHeight > 25000000) throw new Error('Image dimensions exceed the local processing limit.')
      if (imageMode === 'qr') {
        const canvas = document.createElement('canvas')
        canvas.width = image.naturalWidth
        canvas.height = image.naturalHeight
        const context = canvas.getContext('2d', { willReadFrequently: true })
        if (!context) throw new Error('Local image decoding is unavailable in this browser.')
        context.drawImage(image, 0, 0)
        const pixels = context.getImageData(0, 0, canvas.width, canvas.height)
        const decoded = jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'attemptBoth' })?.data.trim()
        if (!decoded) throw new Error('No QR content was detected in this image.')
        const isUrl = /^(https?:\/\/|www\.)/i.test(decoded.trim())
        setImageStatus('QR content decoded locally. The destination has not been opened.')
        await analyzeImageText(decoded, 'qr_image', file.name, isUrl ? 'url' : 'combined')
        return
      }
      setImageKind('screenshot')
      setImageStatus('Loading the local English OCR model…')
      const { createWorker } = await import('tesseract.js')
      const worker = await createWorker('eng', 1, {
        logger: message => {
          if (message.status === 'recognizing text') {
            setImageStatus(`Local OCR progress: ${Math.round(message.progress * 100)}%`)
          }
        },
      })
      let extracted
      try {
        const { data } = await worker.recognize(image)
        extracted = data.text.trim()
      } finally {
        await worker.terminate()
      }
      if (!extracted) throw new Error('No visible text was extracted from this screenshot.')
      const elements = []
      if (/\b(log ?in|sign ?in|password|otp|verification code)\b/i.test(extracted)) elements.push('login or credential prompt')
      if (/\b(pay|payment|card|bank|refund|billing|cvv)\b/i.test(extracted)) elements.push('payment-related prompt')
      const brandRefs = (await api.get('/api/brands')).data
      const matchedBrands = brandRefs.filter(brand => extracted.toLowerCase().includes(brand.name.toLowerCase())).map(brand => brand.name)
      const analyzedText = [
        'Screenshot OCR text:',
        extracted,
        matchedBrands.length ? `Recognized trusted-brand names: ${matchedBrands.join(', ')}.` : '',
        elements.length ? `Visible elements: ${elements.join(', ')}.` : '',
        'Brand similarity is an indicator only, not proof of impersonation.',
      ].filter(Boolean).join('\n')
      setImageStatus('Text extracted locally. The screenshot was not uploaded. Brand-name matches are indicators; logos are not pixel-classified.')
      await analyzeImageText(analyzedText, 'screenshot', file.name, 'combined')
    } catch (err) {
      setImageStatus('')
      setError(err.message || 'The image could not be processed locally.')
    }
  }

  const submit = async e => {
    e.preventDefault()
    const trimmed = content.trim()
    if (trimmed.length < 3) {
      setError('Enter at least 3 characters to run threat analysis.')
      return
    }
    setBusy(true); setError('')
    try {
      const { data } = await api.post('/api/analyze', {
        content: trimmed,
        analysis_type: type,
        evidence_metadata: imageKind ? { kind: imageKind, filename: imageName } : {},
      })
      setResult(data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Analysis could not be completed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <PageHead
        eyebrow="Threat analysis"
        title={defaultType === 'url' ? 'URL Intelligence' : defaultType === 'message' ? 'Message Intelligence' : 'Threat Analysis Workspace'}
        subtitle="Submit URLs, SMS, emails, Tamil-English text, QR codes, or screenshots. Submitted URLs are never executed or visited."
      />
      {result && <KillChainScrubber result={result} />}
      <div className="analysis-layout">
        <form className="panel analyzer" onSubmit={submit}>
          <div className="panel-head">
            <div>
              <span>{defaultType === 'url' ? 'Suspicious URL' : defaultType === 'message' ? 'Suspicious message' : 'Indicator submission'}</span>
              <small>Preserves original content · {content.length}/10,000 chars</small>
            </div>
          </div>
          {defaultType === 'combined' && (
            <div className="segmented">
              {['combined', 'url', 'message', 'brand'].map(t => (
                <button type="button" key={t} className={type === t ? 'active' : ''} onClick={() => setType(t)}>{t}</button>
              ))}
            </div>
          )}
          <div className="segmented image-modes">
            <button type="button" className={imageMode === 'qr' ? 'active' : ''} onClick={() => setImageMode('qr')}><QrCode size={13} /> QR code</button>
            <button type="button" className={imageMode === 'screenshot' ? 'active' : ''} onClick={() => setImageMode('screenshot')}><ImageIcon size={13} /> Website screenshot</button>
          </div>
          <label className="image-upload">
            <input type="file" accept="image/*" onChange={uploadImage} />
            <Upload size={15} /><span>Inspect QR image or website screenshot</span>
            <small>Local image processing · up to 10 MB</small>
          </label>
          {imagePreview && (
            <div className="image-preview">
              <img src={imagePreview} alt="Uploaded evidence preview" />
              <div><strong>{imageName}</strong>{imageStatus && <small>{imageStatus}</small>}</div>
            </div>
          )}
          <div className="sample-chips" role="group" aria-label="Quick sample indicators">
            <span>Quick sample:</span>
            <button type="button" className="sample-chip" onClick={() => { setType('url'); setContent('http://hdfc-kyc-verify.tk/login?otp=required') }}>URL Phish</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('URGENT: Ungal SBI account block aagum! Immediate-ah KYC update pannunga: http://sbi-kyc-update.tk/verify') }}>Tamil-English Smish</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('PayPal account suspended: verify billing immediately at https://paypa1-secure-check.top/login') }}>Brand Lookalike</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('Team standup moved to 10:30 AM IST in conference room B.') }}>Safe Message</button>
          </div>
          <textarea
            required
            minLength="3"
            maxLength="10000"
            value={content}
            onChange={e => setContent(e.target.value)}
            placeholder={defaultType === 'message'
              ? 'Paste SMS, email, WhatsApp, Tamil Unicode, or Tanglish text…'
              : defaultType === 'url'
                ? 'Enter a suspicious URL (e.g., http://paypa1-verify.tk/login)…'
                : 'Enter a URL, phishing message, Tamil-English text, or brand claim…'}
          />
          {error && <div className="form-error" role="alert">{error}</div>}
          <button className="primary-btn" disabled={busy}>
            {busy ? <LoaderCircle className="spin" size={17} /> : <Search size={17} />} Run analysis
          </button>
        </form>

        <section className="panel result-panel">
          <div className="panel-head">
            <div>
              <span>Analysis result</span>
              <small>Explainable risk scoring &amp; multi-channel evidence</small>
            </div>
            {result && <StatusBadge value={result.risk_category} />}
          </div>
          {busy ? (
            <SkeletonBlock rows={6} />
          ) : !result ? (
            <div className="empty-state">
              <ShieldAlert size={38} />
              <h3>Awaiting submission</h3>
              <p>Risk score, threat probability, model confidence, and evidence provenance will appear here.</p>
            </div>
          ) : (
            <div className="result-body">
              <RiskMeter score={result.risk_score} category={result.risk_category} />
              <div className="verdict three-col">
                <div><span>Classification</span><strong>{result.result_category}</strong></div>
                <div><span>Threat probability</span><strong>{Math.round((result.threat_probability || 0) * 100)}%</strong></div>
                <div><span>Evidence confidence</span><strong>{Math.round((result.model_confidence || 0) * 100)}%</strong></div>
              </div>
              {result.language_hint && (
                <div className="chip-row"><span className="chip">Language: {result.language_hint}</span></div>
              )}
              {result.explanation && (
                <>
                  <h4>Model explanation</h4>
                  <p>{result.explanation}</p>
                </>
              )}
              <p className="muted-note">{result.uncertainty}</p>

              {result.contributing_indicators?.length > 0 && (
                <>
                  <h4>Contributing indicators</h4>
                  <div className="indicator-list">
                    {result.contributing_indicators.map((item, idx) => (
                      <div className="indicator-row" key={`${item.indicator}-${idx}`}>
                        <div>
                          <strong>{item.indicator.replaceAll('_', ' ')}</strong>
                          <small>{item.detail}</small>
                        </div>
                        <div className="indicator-badges">
                          <StatusBadge value={item.severity} />
                          <span className="score-pill">+{item.score_delta}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </>
              )}

              {result.indicators?.length > 0 && (
                <>
                  <h4>Extracted entities (defanged copy)</h4>
                  <div className="chip-row">
                    {result.indicators.map((ind, idx) => (
                      <DefangedIndicator key={`${ind.type}-${idx}`} type={ind.type} value={ind.value} />
                    ))}
                  </div>
                </>
              )}

              {result.feed_matches?.length > 0 && (
                <>
                  <h4>Threat intelligence evidence</h4>
                  <ul>
                    {result.feed_matches.map(f => (
                      <li key={f.id}>
                        <strong>{f.source}</strong> · <StatusBadge value={f.status} /> · {f.details} ({new Date(f.collected_at).toLocaleString()})
                      </li>
                    ))}
                  </ul>
                </>
              )}

              <h4>Evidence summary</h4>
              <p>{result.evidence_summary}</p>
              <h4>Reasons</h4>
              <ul>{(result.reasons || '').split(' | ').filter(Boolean).map((x, i) => <li key={i}>{x}</li>)}</ul>
              <h4>Recommended actions</h4>
              <ul>{(result.recommendations || '').split(' | ').filter(Boolean).map((x, i) => <li key={i}>{x}</li>)}</ul>
              {result.evidence_records?.length > 0 && (
                <>
                  <h4>Evidence provenance</h4>
                  <ul>
                    {result.evidence_records.map(e => (
                      <li key={e.id}>{e.id} · {e.type} · {e.source} · {e.verification_status} · {new Date(e.collected_at).toLocaleString()}</li>
                    ))}
                  </ul>
                </>
              )}
              {result.campaign?.name && (
                <div className="campaign-note"><Activity size={16} /> Correlated with <b>{result.campaign.name}</b></div>
              )}
              {result.id && (
                <a
                  className="secondary-btn"
                  href={`${api.defaults.baseURL}/api/reports/${result.id}.pdf`}
                  onClick={event => { event.preventDefault(); requestReportDownload(result.id) }}
                >
                  <Download size={16} /> Download PDF
                </a>
              )}
            </div>
          )}
        </section>
      </div>
    </>
  )
}

export function HistoryPage() {
  const [searchParams] = useSearchParams()
  const initialQ = searchParams.get('q') || ''
  const [rows, setRows] = useState([])
  const [q, setQ] = useState(initialQ)
  const [category, setCategory] = useState('')
  const [risk, setRisk] = useState('')
  const [loading, setLoading] = useState(true)
  const [selected, setSelected] = useState(null)

  const load = (queryOverride = q, catOverride = category, riskOverride = risk) => {
    setLoading(true)
    api.get('/api/analyses', { params: { q: queryOverride, category: catOverride, risk: riskOverride } })
      .then(r => setRows(r.data))
      .catch(() => setRows([]))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    setQ(initialQ)
    load(initialQ, category, risk)
  }, [initialQ])

  return (
    <>
      <PageHead
        eyebrow="Investigations"
        title="Investigation History"
        subtitle="Search and filter stored analysis records across URLs, messages, brands, and IOCs."
        action={<button type="button" className="secondary-btn" onClick={() => load()}><Search size={16} /> Search</button>}
      />
      <form className="filter-bar" onSubmit={e => { e.preventDefault(); load() }}>
        <div className="search-box">
          <Search size={16} />
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="Search content, domain, IP, or verdict" />
        </div>
        <select value={category} onChange={e => { setCategory(e.target.value); load(q, e.target.value, risk) }}>
          <option value="">All verdicts</option>
          <option>Suspicious</option>
          <option>Known malicious</option>
          <option>Likely legitimate</option>
          <option>Insufficient evidence</option>
        </select>
        <select value={risk} onChange={e => { setRisk(e.target.value); load(q, category, e.target.value) }}>
          <option value="">All risk levels</option>
          <option>Critical</option>
          <option>High</option>
          <option>Medium</option>
          <option>Low</option>
        </select>
      </form>
      <section className="panel">
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>ID</th><th>Type</th><th>Submitted content</th><th>Verdict</th><th>Risk</th><th>Review</th><th>Created</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {rows.map(r => (
                <tr key={r.id}>
                  <td>SCX-{String(r.id).padStart(6, '0')}</td>
                  <td><span className="chip">{r.analysis_type}</span></td>
                  <td className="mono">{r.submitted_content.slice(0, 62)}{r.submitted_content.length > 62 ? '…' : ''}</td>
                  <td><StatusBadge value={r.result_category} /></td>
                  <td><strong>{r.risk_score ?? 0}/100</strong> <StatusBadge value={r.risk_category} /></td>
                  <td>{r.reviewer_status}</td>
                  <td>{new Date(r.created_at).toLocaleString()}</td>
                  <td className="action-cell">
                    <button type="button" className="icon-inline-btn" title="Inspect details" onClick={() => setSelected(r)}><Eye size={15} /></button>
                    <a
                      className="table-link"
                      href={`${api.defaults.baseURL}/api/reports/${r.id}.pdf`}
                      aria-label={`Download report for investigation ${r.id}`}
                      onClick={event => { event.preventDefault(); requestReportDownload(r.id) }}
                    >
                      <Download size={15} />
                    </a>
                  </td>
                </tr>
              ))}
              {!loading && !rows.length && <tr><td colSpan="8" className="empty">No matching investigations found.</td></tr>}
              {loading && <tr><td colSpan="8"><SkeletonBlock rows={4} /></td></tr>}
            </tbody>
          </table>
        </div>
      </section>
      <EnrichmentDrawer item={selected} onClose={() => setSelected(null)} />
    </>
  )
}

export function CampaignPage() {
  const [rows, setRows] = useState([])
  const [loading, setLoading] = useState(true)
  const [detail, setDetail] = useState(null)
  const [detailLoading, setDetailLoading] = useState(false)

  useEffect(() => {
    api.get('/api/campaigns')
      .then(r => setRows(r.data))
      .catch(() => setRows([]))
      .finally(() => setLoading(false))
  }, [])

  const inspectCampaign = (id) => {
    setDetailLoading(true)
    api.get(`/api/campaigns/${id}`)
      .then(r => setDetail(r.data))
      .catch(() => setDetail(null))
      .finally(() => setDetailLoading(false))
  }

  return (
    <>
      <PageHead
        eyebrow="Cross-channel intelligence"
        title="Campaign Intelligence"
        subtitle="Unified incidents correlated by shared domains, URLs, IPs, phones, emails, impersonated brands, or message similarity."
      />
      <div className="card-grid">
        {rows.map(c => (
          <article className="panel campaign-card" key={c.id}>
            <div className="campaign-top">
              <div className="campaign-icon"><Activity size={20} /></div>
              <StatusBadge value={`${Math.round(c.confidence * 100)}% confidence`} />
            </div>
            <h3>{c.name}</h3>
            <p>{c.description}</p>
            <div className="campaign-meta">
              <span>{c.analysis_ids.length} incidents</span>
              {c.channels?.length > 0 && <span>Channels: {c.channels.join(', ')}</span>}
              <span>First {new Date(c.first_seen).toLocaleDateString()}</span>
              <span>Last {new Date(c.last_seen).toLocaleDateString()}</span>
            </div>
            <h4>Relationship evidence</h4>
            <ul>{c.evidence.slice(0, 4).map((e, i) => <li key={i}>{e}</li>)}</ul>
            <button type="button" className="secondary-btn compact" onClick={() => inspectCampaign(c.id)}>
              <Eye size={14} /> Inspect unified incident view
            </button>
          </article>
        ))}
      </div>
      {loading && <section className="panel"><SkeletonBlock rows={4} /></section>}
      {!loading && !rows.length && (
        <section className="panel empty-state">
          <Activity size={38} />
          <h3>No campaigns correlated yet</h3>
          <p>Submit at least two related incidents sharing indicators, brands, or text patterns to correlate a campaign.</p>
        </section>
      )}
      {(detail || detailLoading) && (
        <div className="modal-backdrop" onClick={() => setDetail(null)}>
          <div className="modal-card wide" onClick={e => e.stopPropagation()}>
            <div className="modal-head">
              <div>
                <p className="eyebrow">Unified Campaign View</p>
                <h3>{detail ? `${detail.name} (${Math.round(detail.confidence * 100)}% confidence)` : 'Loading campaign…'}</h3>
              </div>
              <button type="button" className="icon-btn" onClick={() => setDetail(null)}><X size={16} /></button>
            </div>
            {detail ? (
              <div className="modal-body">
                <p>{detail.description}</p>
                <h4>Documented correlation evidence</h4>
                <ul>{detail.evidence.map((ev, i) => <li key={i}>{ev}</li>)}</ul>
                <h4>Correlated cross-channel incidents ({detail.analyses.length})</h4>
                <div className="table-wrap">
                  <table>
                    <thead><tr><th>ID</th><th>Channel</th><th>Verdict</th><th>Risk</th><th>Content</th></tr></thead>
                    <tbody>
                      {detail.analyses.map(a => (
                        <tr key={a.id}>
                          <td>SCX-{String(a.id).padStart(6, '0')}</td>
                          <td><span className="chip">{a.analysis_type}</span></td>
                          <td><StatusBadge value={a.result_category} /></td>
                          <td>{a.risk_score}/100 ({a.risk_category})</td>
                          <td className="mono">{a.submitted_content.slice(0, 75)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : <SkeletonBlock rows={4} />}
          </div>
        </div>
      )}
    </>
  )
}

export function GraphPage() {
  const containerRef = useRef(null)
  const cyRef = useRef(null)
  const [elements, setElements] = useState([])
  const [selected, setSelected] = useState(null)
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState('ALL')
  const [riskFilter, setRiskFilter] = useState('ALL')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const navigate = useNavigate()

  useEffect(() => {
    setLoading(true)
    api.get('/api/graph')
      .then(({ data }) => setElements(data.elements || []))
      .catch(e => setError(e.response?.data?.detail || 'Graph data could not be loaded.'))
      .finally(() => setLoading(false))
  }, [])

  const filteredElements = useMemo(() => {
    const nodes = elements.filter(el => !el.data.source)
    const edges = elements.filter(el => el.data.source)
    const q = search.trim().toLowerCase()
    const visibleIds = new Set()
    for (const n of nodes) {
      const d = n.data
      const matchesType = typeFilter === 'ALL' || d.type === typeFilter
      const matchesRisk = riskFilter === 'ALL' || d.risk_category === riskFilter || d.type !== 'Incident'
      const matchesQuery = !q || `${d.label || ''} ${d.full_value || ''} ${d.summary || ''}`.toLowerCase().includes(q)
      if (matchesType && matchesRisk && matchesQuery) visibleIds.add(d.id)
    }
    const keptEdges = edges.filter(e => visibleIds.has(e.data.source) && visibleIds.has(e.data.target))
    const keptNodes = nodes.filter(n => visibleIds.has(n.data.id))
    return [...keptNodes, ...keptEdges]
  }, [elements, search, typeFilter, riskFilter])

  useEffect(() => {
    if (!containerRef.current || !filteredElements.length) {
      if (cyRef.current) {
        cyRef.current.destroy()
        cyRef.current = null
      }
      return undefined
    }
    const isDark = document.documentElement.dataset.theme === 'dark'
    const labelColor = isDark ? '#F0FDF4' : '#0F1713'
    const edgeBg = isDark ? '#080B0A' : '#F6F7FB'
    const nodeFill = isDark ? '#111715' : '#FFFFFF'
    const cy = cytoscape({
      container: containerRef.current,
      elements: filteredElements,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': nodeFill,
            'label': 'data(label)',
            'color': labelColor,
            'font-size': '9px',
            'text-valign': 'bottom',
            'text-margin-y': '6px',
            'width': '34px',
            'height': '34px',
            'border-width': '2px',
            'border-color': '#00E676',
          },
        },
        {
          selector: 'node[type="Campaign"]',
          style: { 'background-color': isDark ? '#0B291B' : '#ECFDF5', 'border-color': '#00E676', 'shape': 'diamond', 'width': '46px', 'height': '46px' },
        },
        {
          selector: 'node[risk_category="Critical"]',
          style: { 'background-color': isDark ? '#3B0D0C' : '#FEE2E2', 'border-color': '#FF3B30' },
        },
        {
          selector: 'node[risk_category="High"]',
          style: { 'background-color': isDark ? '#431407' : '#FFEDD5', 'border-color': '#F97316' },
        },
        {
          selector: 'node[risk_category="Medium"]',
          style: { 'background-color': isDark ? '#422006' : '#FEF3C7', 'border-color': '#EAB308' },
        },
        {
          selector: 'node[risk_category="Low"]',
          style: { 'background-color': isDark ? '#064E3B' : '#D1FAE5', 'border-color': '#10B981' },
        },
        {
          selector: 'node[type="Brand"]',
          style: { 'background-color': isDark ? '#422006' : '#FEF3C7', 'border-color': '#F59E0B', 'shape': 'hexagon' },
        },
        {
          selector: 'node[type="IP"]',
          style: { 'background-color': isDark ? '#1E293B' : '#E2E8F0', 'border-color': '#3B82F6', 'shape': 'round-rectangle' },
        },
        {
          selector: 'node[type="URL"], node[type="Domain"]',
          style: { 'background-color': isDark ? '#0D261A' : '#ECFDF5', 'border-color': '#00E676' },
        },
        {
          selector: 'node:selected',
          style: { 'border-width': '4px', 'border-color': '#00E676' },
        },
        {
          selector: 'edge',
          style: {
            'width': '1.8',
            'line-color': isDark ? '#253830' : '#CBD5E1',
            'target-arrow-color': '#00E676',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            'label': 'data(label)',
            'color': '#64748B',
            'font-size': '7px',
            'text-background-color': edgeBg,
            'text-background-opacity': 0.9,
          },
        },
      ],
      layout: { name: 'cose', animate: false, fit: true, padding: 36 },
    })
    cy.on('tap', 'node', evt => setSelected(evt.target.data()))
    cyRef.current = cy
    return () => {
      cy.destroy()
      cyRef.current = null
    }
  }, [filteredElements])

  const zoomBy = (factor) => {
    const cy = cyRef.current
    if (!cy) return
    cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } })
  }

  return (
    <>
      <PageHead
        eyebrow="Relationship intelligence"
        title="Threat Relationship Graph"
        subtitle="Explore connected URLs, domains, IPs, brands, messages, and campaigns. Select any node for evidence."
      />
      {error && <div className="form-error">{error}</div>}
      <div className="graph-toolbar panel">
        <div className="search-box">
          <Search size={15} />
          <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Filter nodes by domain, brand, IP, or SCX ID…" />
        </div>
        <select value={typeFilter} onChange={e => setTypeFilter(e.target.value)} aria-label="Filter by node type">
          <option value="ALL">All entities</option>
          <option value="Incident">Incidents</option>
          <option value="Campaign">Campaigns</option>
          <option value="URL">URLs</option>
          <option value="Domain">Domains</option>
          <option value="IP">IP addresses</option>
          <option value="Brand">Brands</option>
          <option value="Phone">Phones</option>
          <option value="Email">Emails</option>
        </select>
        <select value={riskFilter} onChange={e => setRiskFilter(e.target.value)} aria-label="Filter by risk category">
          <option value="ALL">All risk levels</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
        <div className="graph-controls">
          <button type="button" className="icon-btn" title="Zoom in" onClick={() => zoomBy(1.25)}><ZoomIn size={16} /></button>
          <button type="button" className="icon-btn" title="Zoom out" onClick={() => zoomBy(0.8)}><ZoomOut size={16} /></button>
          <button type="button" className="icon-btn" title="Fit graph" onClick={() => cyRef.current?.fit(undefined, 36)}><Maximize2 size={16} /></button>
        </div>
      </div>

      <div className="graph-legend" aria-label="Graph entity and risk legend">
        <span className="legend-item"><i className="legend-dot diamond" style={{ borderColor: '#00E676', background: '#0B291B' }} />Campaign</span>
        <span className="legend-item"><i className="legend-dot" style={{ borderColor: '#FF3B30', background: '#3B0D0C' }} />Critical</span>
        <span className="legend-item"><i className="legend-dot" style={{ borderColor: '#F97316', background: '#431407' }} />High</span>
        <span className="legend-item"><i className="legend-dot" style={{ borderColor: '#EAB308', background: '#422006' }} />Medium</span>
        <span className="legend-item"><i className="legend-dot" style={{ borderColor: '#00C853', background: '#064E3B' }} />Low / Safe</span>
        <span className="legend-item"><i className="legend-dot hex" style={{ borderColor: '#F59E0B', background: '#422006' }} />Brand</span>
        <span className="legend-item"><i className="legend-dot square" style={{ borderColor: '#3B82F6', background: '#1E293B' }} />IP</span>
        <span className="legend-item"><i className="legend-dot" style={{ borderColor: '#00E676', background: '#0D261A' }} />URL / Domain</span>
      </div>

      <div className="graph-layout">
        <section className="panel graph-panel">
          {loading ? (
            <SkeletonBlock rows={6} />
          ) : !filteredElements.length ? (
            <div className="empty-state"><Filter size={28} /><h3>No matching graph entities</h3><p>Adjust filters or submit analyses to populate the threat graph.</p></div>
          ) : (
            <div ref={containerRef} className="cytoscape" />
          )}
        </section>
        <aside className="panel inspector">
          <div className="panel-head"><div><span>Node inspector</span><small>Selected entity metadata</small></div></div>
          {selected ? (
            <div className="inspector-body">
              <h3>{selected.label}</h3>
              <dl>
                <dt>Type</dt><dd>{selected.type || 'Unknown'}</dd>
                <dt>ID</dt><dd className="mono">{selected.id}</dd>
                {selected.risk_category && <><dt>Risk / Tag</dt><dd><StatusBadge value={selected.risk_category} /></dd></>}
                {selected.risk_score != null && <><dt>Risk Score</dt><dd>{selected.risk_score}/100</dd></>}
                {selected.result_category && <><dt>Verdict</dt><dd>{selected.result_category}</dd></>}
                {selected.threat_probability != null && <><dt>Threat Probability</dt><dd>{Math.round(selected.threat_probability * 100)}%</dd></>}
                {selected.confidence != null && <><dt>Confidence</dt><dd>{Math.round(selected.confidence * 100)}%</dd></>}
                {selected.full_value && <><dt>Full Indicator (Defanged)</dt><dd><DefangedIndicator type={selected.type} value={selected.full_value} /></dd></>}
                {selected.summary && <><dt>Submitted Content</dt><dd>{selected.summary}</dd></>}
                {selected.description && <><dt>Description</dt><dd>{selected.description}</dd></>}
              </dl>
              {selected.analysisId && (
                <div className="inspector-actions">
                  <button type="button" className="secondary-btn compact" onClick={() => navigate(`/history?q=${selected.analysisId}`)}>
                    <Eye size={14} /> Open in History
                  </button>
                  <button type="button" className="secondary-btn compact" onClick={() => requestReportDownload(selected.analysisId)}>
                    <Download size={14} /> PDF
                  </button>
                </div>
              )}
            </div>
          ) : (
            <div className="empty-state small"><Search size={28} /><p>Select any graph node to inspect indicators and evidence.</p></div>
          )}
        </aside>
      </div>
    </>
  )
}

export function TimelinePage() {
  const [rows, setRows] = useState([])
  const [drift, setDrift] = useState(null)
  useEffect(() => {
    api.get('/api/timeline').then(r => setRows(r.data)).catch(() => setRows([]))
    api.get('/api/temporal/drift').then(r => setDrift(r.data)).catch(() => {})
  }, [])
  return (
    <>
      <PageHead eyebrow="Temporal intelligence" title="Campaign Timeline" subtitle="New and active domains observed over time." />
      <section className="panel drift-panel">
        <div className="panel-head"><div><span>Feature distribution monitoring</span><small>7-day comparison · no automatic model retraining</small></div><StatusBadge value={drift?.status || 'Loading'} /></div>
        <div className="drift-body">
          <p>{drift?.message || 'Loading the organization-scoped drift summary.'}</p>
          {drift?.alerts?.map((alert, i) => (
            <div className="drift-alert" key={`${alert.feature}-${i}`}>
              <AlertTriangle size={15} />
              <span><strong>{alert.feature}</strong> changed by up to {Math.round(alert.max_absolute_delta * 100)} percentage points.</span>
            </div>
          ))}
          <div className="performance-monitor">
            <strong>Time-separated model performance</strong>
            <StatusBadge value={drift?.model_performance?.status || 'Loading'} />
            <p>{drift?.model_performance?.message || 'Awaiting research evaluation history.'}</p>
            {drift?.model_performance?.comparison_count > 0 && (
              <small>Macro-F1: {drift.model_performance.earlier_test_macro_f1.toFixed(3)} → {drift.model_performance.latest_test_macro_f1.toFixed(3)} · {drift.model_performance.model_version}</small>
            )}
          </div>
          <small>{drift?.recommendation}</small>
          <p className="muted-note">Distribution shift is a monitoring signal, not proof of model degradation. Review verified, time-separated test performance before changing a model.</p>
        </div>
      </section>
      <section className="panel timeline-panel">
        <div className="chart-wrap tall">
          {rows.length ? (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={rows} syncId="soc-trends">
                <CartesianGrid stroke="rgba(163, 191, 176, 0.16)" strokeDasharray="4 4" />
                <XAxis dataKey="date" stroke="#6C897B" />
                <YAxis allowDecimals={false} stroke="#6C897B" />
                <Tooltip cursor={{ fill: 'rgba(0, 230, 118, 0.08)' }} />
                <Legend />
                <Bar dataKey="new_domains" fill="#00E676" name="New domains" radius={[4, 4, 0, 0]} />
                <Bar dataKey="active_domains" fill="#00C853" name="Active domains" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : <div className="chart-empty">Submit URL or message analyses containing domains to populate the timeline.</div>}
        </div>
      </section>
    </>
  )
}

export function BrandsPage() {
  const [brands, setBrands] = useState([])
  const [editingId, setEditingId] = useState(null)
  const [name, setName] = useState('')
  const [domains, setDomains] = useState('')
  const [category, setCategory] = useState('general')
  const [error, setError] = useState('')
  const isAdmin = JSON.parse(localStorage.getItem('scamnex_user') || '{}').role === 'org_admin'
  const load = () => api.get('/api/brands').then(r => setBrands(r.data)).catch(() => setBrands([]))
  useEffect(() => { load() }, [])

  const saveBrand = async e => {
    e.preventDefault(); setError('')
    const domainList = domains.split(',').map(d => d.trim()).filter(Boolean)
    try {
      if (editingId) {
        await api.put(`/api/brands/${editingId}`, { name, official_domains: domainList, category })
      } else {
        await api.post('/api/brands', { name, official_domains: domainList, category })
      }
      setEditingId(null); setName(''); setDomains(''); setCategory('general'); load()
    } catch (err) {
      setError(err.response?.data?.detail || 'Trusted reference could not be saved.')
    }
  }

  return (
    <>
      <PageHead eyebrow="Brand protection" title="Brand Impersonation" subtitle="Trusted references are configurable. Homoglyphs, typosquatting, and subdomain spoofing are flagged with domain evidence." />
      {isAdmin && (
        <form className="panel brand-config" onSubmit={saveBrand}>
          <h3>{editingId ? 'Edit trusted brand reference' : 'Add trusted brand reference'}</h3>
          <label>Brand name<input required value={name} onChange={e => setName(e.target.value)} placeholder="e.g. HDFC" /></label>
          <label>Official domains<input required value={domains} onChange={e => setDomains(e.target.value)} placeholder="example.com, example.org" /></label>
          <label>Category<input value={category} onChange={e => setCategory(e.target.value)} /></label>
          {error && <div className="form-error">{error}</div>}
          <div className="brand-form-btns">
            <button className="secondary-btn">{editingId ? 'Update reference' : 'Save trusted reference'}</button>
            {editingId && (
              <button type="button" className="text-btn" onClick={() => { setEditingId(null); setName(''); setDomains(''); setCategory('general') }}>Cancel</button>
            )}
          </div>
        </form>
      )}
      <div className="card-grid brand-grid">
        {brands.map(b => (
          <article className="panel brand-card" key={b.id}>
            <div className="brand-card-top">
              <div className="brand-card-icon"><ShieldCheck size={20} /></div>
              {isAdmin && (
                <button type="button" className="icon-inline-btn" title="Edit brand" onClick={() => { setEditingId(b.id); setName(b.name); setDomains(b.official_domains); setCategory(b.category) }}>
                  <Edit3 size={14} />
                </button>
              )}
            </div>
            <h3>{b.name}</h3>
            <span>{b.category}</span>
            <h4>Official domains</h4>
            <p className="mono">{b.official_domains}</p>
          </article>
        ))}
      </div>
    </>
  )
}

export function SourcesPage() {
  const [settings, setSettings] = useState(null)
  const [loading, setLoading] = useState(true)
  const load = () => {
    setLoading(true)
    api.get('/api/settings')
      .then(r => setSettings(r.data))
      .catch(() => setSettings(null))
      .finally(() => setLoading(false))
  }
  useEffect(() => { load() }, [])
  const feeds = settings?.feeds || [{ name: 'URLhaus', configured: true, last_status: 'Operational' }, { name: 'PhishTank', configured: false, last_status: 'Needs PHISHTANK_API_KEY' }]
  return (
    <>
      <PageHead
        eyebrow="External intelligence"
        title="Threat Intelligence Sources"
        subtitle="Connector configuration, TTL cache health, and lookup provenance. Unavailable feeds are reported transparently."
        action={<button type="button" className="secondary-btn" onClick={load} disabled={loading}><RefreshCw size={15} className={loading ? 'spin' : ''} /> Refresh status</button>}
      />
      {loading && !settings ? <SkeletonBlock rows={4} /> : (
        <div className="source-grid">
          {feeds.map(s => (
            <article className="panel source-card" key={s.name}>
              <div><Globe2 size={20} /><h3>{s.name}</h3></div>
              <div className="source-badges">
                <StatusBadge value={s.configured ? 'Configured' : 'Needs API configuration'} />
                {s.last_status && <StatusBadge value={s.last_status} />}
              </div>
              <p>{s.name === 'URLhaus' ? 'Public lookup connector for malicious URL reporting with optional Auth-Key support and TTL caching.' : 'API-key protected PhishTank connector for verified phishing URL lookups.'}</p>
              <dl className="source-meta">
                <dt>Last checked</dt><dd>{s.last_checked ? new Date(s.last_checked).toLocaleString() : 'Not yet queried'}</dd>
                <dt>Cached entries</dt><dd>{s.cache_entries ?? 0}</dd>
                {s.last_error && <><dt>Last message</dt><dd>{s.last_error}</dd></>}
              </dl>
            </article>
          ))}
        </div>
      )}
    </>
  )
}

export function ReportsPage() {
  const [rows, setRows] = useState([])
  const [loading, setLoading] = useState(true)
  useEffect(() => {
    api.get('/api/analyses')
      .then(r => setRows(r.data))
      .catch(() => setRows([]))
      .finally(() => setLoading(false))
  }, [])
  return (
    <>
      <PageHead eyebrow="Evidence package" title="Evidence and Reports" subtitle="Generate auditable PDF evidence reports with risk scores, threat feeds, and cross-channel correlation." />
      <section className="panel">
        <div className="table-wrap">
          <table>
            <thead><tr><th>Investigation</th><th>Verdict</th><th>Risk Score</th><th>Evidence records</th><th>Campaign</th><th>Report</th></tr></thead>
            <tbody>
              {rows.map(r => (
                <tr key={r.id}>
                  <td>SCX-{String(r.id).padStart(6, '0')}</td>
                  <td><StatusBadge value={r.result_category} /></td>
                  <td>{r.risk_score ?? 0}/100 ({r.risk_category})</td>
                  <td>{r.evidence_records?.length || 0}</td>
                  <td>{r.campaign?.name || 'None established'}</td>
                  <td>
                    <a
                      className="secondary-btn compact"
                      href={`${api.defaults.baseURL}/api/reports/${r.id}.pdf`}
                      onClick={event => { event.preventDefault(); requestReportDownload(r.id) }}
                    >
                      <Download size={15} /> PDF
                    </a>
                  </td>
                </tr>
              ))}
              {!loading && !rows.length && <tr><td colSpan="6" className="empty">No investigations available for report generation yet.</td></tr>}
              {loading && <tr><td colSpan="6"><SkeletonBlock rows={4} /></td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  )
}

export function ReviewPage() {
  const [rows, setRows] = useState([])
  const [status, setStatus] = useState('pending')
  const [loading, setLoading] = useState(true)
  const [activeRow, setActiveRow] = useState(null)
  const [notes, setNotes] = useState('')
  const [reviewError, setReviewError] = useState('')
  const [saving, setSaving] = useState(false)

  const load = () => {
    setLoading(true)
    api.get('/api/analyses', { params: { status } })
      .then(r => setRows(r.data))
      .catch(() => setRows([]))
      .finally(() => setLoading(false))
  }
  useEffect(() => { load() }, [status])

  const submitReview = async (nextStatus, label) => {
    if (!activeRow) return
    setSaving(true); setReviewError('')
    const evidence = (activeRow.evidence_records || []).map(item => `${item.id}: ${item.evidence}`).join('\n').slice(0, 4000)
    try {
      await api.patch(`/api/analyses/${activeRow.id}/review`, {
        status: nextStatus,
        verified_label: label,
        notes,
        evidence,
      })
      setActiveRow(null); setNotes('')
      load()
    } catch (err) {
      setReviewError(err.response?.data?.detail || 'Review could not be saved.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <PageHead eyebrow="Human oversight" title="Analyst Review Workspace" subtitle="Verified analyst labels are audited separately and never used for automatic training." />
      <div className="segmented review-tabs">
        {['pending', 'approved', 'rejected', 'escalated'].map(s => (
          <button type="button" key={s} className={status === s ? 'active' : ''} onClick={() => setStatus(s)}>{s}</button>
        ))}
      </div>
      <section className="panel">
        <div className="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Submitted content</th><th>Verdict</th><th>Risk</th><th>Analyst action</th></tr></thead>
            <tbody>
              {rows.map(r => (
                <tr key={r.id}>
                  <td>SCX-{String(r.id).padStart(6, '0')}</td>
                  <td className="mono">{r.submitted_content.slice(0, 70)}</td>
                  <td><StatusBadge value={r.result_category} /></td>
                  <td>{r.risk_score ?? 0}/100 ({r.risk_category})</td>
                  <td>
                    <div className="row-actions">
                      <button type="button" onClick={() => { setActiveRow(r); setNotes(''); setReviewError('') }}>
                        <ClipboardCheck size={14} /> Review &amp; Label
                      </button>
                    </div>
                    {r.reviews?.[0]?.verified_label && (
                      <small className="review-meta">Latest: {r.reviews[0].verified_label} · analyst #{r.reviews[0].reviewer_id} · {new Date(r.reviews[0].created_at).toLocaleString()}</small>
                    )}
                    {r.reviews?.[0]?.evidence && <small className="review-evidence">{r.reviews[0].evidence.slice(0, 220)}</small>}
                  </td>
                </tr>
              ))}
              {!loading && !rows.length && <tr><td colSpan="5" className="empty">No investigations in "{status}" status.</td></tr>}
              {loading && <tr><td colSpan="5"><SkeletonBlock rows={4} /></td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      {activeRow && (
        <div className="modal-backdrop" onClick={() => setActiveRow(null)}>
          <div className="modal-card" onClick={e => e.stopPropagation()}>
            <div className="modal-head">
              <div>
                <p className="eyebrow">Analyst Verification</p>
                <h3>SCX-{String(activeRow.id).padStart(6, '0')}</h3>
              </div>
              <button type="button" className="icon-btn" onClick={() => setActiveRow(null)}><X size={16} /></button>
            </div>
            <div className="modal-body">
              <p className="mono">{activeRow.submitted_content}</p>
              <label className="modal-label">Analyst verification notes
                <div className="sample-chips" role="group" aria-label="Quick sample indicators">
            <span>Quick sample:</span>
            <button type="button" className="sample-chip" onClick={() => { setType('url'); setContent('http://hdfc-kyc-verify.tk/login?otp=required') }}>URL Phish</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('URGENT: Ungal SBI account block aagum! Immediate-ah KYC update pannunga: http://sbi-kyc-update.tk/verify') }}>Tamil-English Smish</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('PayPal account suspended: verify billing immediately at https://paypa1-secure-check.top/login') }}>Brand Lookalike</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('Team standup moved to 10:30 AM IST in conference room B.') }}>Safe Message</button>
          </div>
          <textarea rows="3" value={notes} onChange={e => setNotes(e.target.value)} placeholder="Document verification rationale or IOC findings…" />
              </label>
              {reviewError && <div className="form-error">{reviewError}</div>}
              <div className="row-actions modal-actions">
                <button type="button" disabled={saving} onClick={() => submitReview('approved', 'confirmed_malicious')}><ShieldAlert size={15} /> Confirm malicious</button>
                <button type="button" disabled={saving} onClick={() => submitReview('approved', 'confirmed_legitimate')}><CheckCircle2 size={15} /> Confirm legitimate</button>
                <button type="button" disabled={saving} onClick={() => submitReview('escalated', 'inconclusive')}><AlertTriangle size={15} /> Escalate</button>
                <button type="button" disabled={saving} onClick={() => submitReview('rejected', 'inconclusive')}><X size={15} /> Reject</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  )
}

export function SettingsPage() {
  const [settings, setSettings] = useState(null)
  useEffect(() => { api.get('/api/settings').then(r => setSettings(r.data)).catch(() => setSettings(null)) }, [])
  const [inviteToken, setInviteToken] = useState('')
  const [inviteMessage, setInviteMessage] = useState('')
  const acceptInvite = async e => {
    e.preventDefault(); setInviteMessage('')
    try {
      const { data } = await api.post('/api/organization/invitations/accept', { token: inviteToken })
      setInviteMessage(`Joined organization ${data.organization_id} as ${data.role}. Sign in again to refresh your workspace.`)
    } catch (err) {
      setInviteMessage(err.response?.data?.detail || 'Invitation could not be accepted.')
    }
  }
  return (
    <>
      <PageHead eyebrow="Platform" title="Settings" subtitle="Runtime AI/ML models, safe inspection status, and organization access." />
      <div className="settings-grid">
        <section className="panel setting-card">
          <div className="setting-icon"><FileText size={20} /></div>
          <h3>Message &amp; URL ML Baselines</h3>
          <StatusBadge value={settings?.ml_configured ? 'Configured' : 'Not configured'} />
          <p>
            Message NLP: {settings?.ml_configured ? `Configured (${settings.ml_sample_count || 0} seed rows)` : settings?.ml_error || 'Unavailable'}.<br />
            URL classifier: {settings?.url_ml_configured ? `Configured (${settings.url_ml_sample_count || 0} seed URLs)` : settings?.url_ml_error || 'Unavailable'}.
          </p>
        </section>
        <section className="panel setting-card">
          <div className="setting-icon"><UserRound size={20} /></div>
          <h3>Analyst profile</h3>
          <p><strong>{settings?.user?.name || 'Analyst'}</strong><br />{settings?.user?.email || ''}</p>
          <span>{settings?.user?.role || 'analyst'}</span>
        </section>
        <section className="panel setting-card">
          <div className="setting-icon"><ShieldAlert size={20} /></div>
          <h3>Live URL inspection</h3>
          <StatusBadge value="Disabled" />
          <p>{settings?.url_inspection?.reason || 'Suspicious URLs are never opened.'}</p>
        </section>
        <section className="panel setting-card">
          <div className="setting-icon"><Users size={20} /></div>
          <h3>Join an organization</h3>
          <form onSubmit={acceptInvite}>
            <label>One-time invitation code<input required value={inviteToken} onChange={e => setInviteToken(e.target.value)} placeholder="Paste code from your organization admin" /></label>
            <button className="secondary-btn">Accept invitation</button>
          </form>
          {inviteMessage && <p role="status">{inviteMessage}</p>}
        </section>
      </div>
    </>
  )
}

export function OrganizationPage() {
  const [summary, setSummary] = useState(null)
  const [audit, setAudit] = useState([])
  const [email, setEmail] = useState('')
  const [invite, setInvite] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => {
    api.get('/api/organization/summary').then(r => setSummary(r.data)).catch(e => setError(e.response?.data?.detail || 'Organization data could not be loaded.'))
    api.get('/api/organization/audit').then(r => setAudit(r.data)).catch(() => {})
  }, [])
  const createInvite = async e => {
    e.preventDefault(); setError(''); setInvite(null)
    try {
      const { data } = await api.post('/api/organization/invitations', { email })
      setInvite(data); setEmail('')
      api.get('/api/organization/audit').then(r => setAudit(r.data))
    } catch (err) {
      setError(err.response?.data?.detail || 'Invitation could not be created.')
    }
  }
  return (
    <>
      <PageHead eyebrow="Organization operations" title="Organization Threat Dashboard" subtitle="Shared incident and campaign totals are scoped to your organization." />
      {error && <div className="form-error">{error}</div>}
      <div className="metric-grid">
        {[['Organization', summary?.organization || '—'], ['Analysts', summary?.analysts ?? 0], ['Incidents', summary?.incidents ?? 0], ['Campaigns', summary?.campaigns ?? 0]].map(([label, value]) => (
          <div className="metric-card" key={label}><div className="metric-icon"><Building2 size={20} /></div><div><span>{label}</span><strong>{value}</strong></div></div>
        ))}
      </div>
      <div className="dashboard-grid">
        <section className="panel setting-card">
          <div className="setting-icon"><Users size={20} /></div>
          <h3>Invite an analyst</h3>
          <p>Invitations expire after 24 hours and can only be accepted by the matching account email.</p>
          <form onSubmit={createInvite}>
            <label>Analyst email<input required type="email" value={email} onChange={e => setEmail(e.target.value)} /></label>
            <button className="primary-btn">Create invitation</button>
          </form>
          {invite && <div className="invite-code"><strong>One-time invitation code</strong><code>{invite.token}</code><small>Expires {new Date(invite.expires_at).toLocaleString()}</small></div>}
        </section>
        <section className="panel">
          <div className="panel-head"><div><span>Organization audit log</span><small>Recent access and configuration events</small></div></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Actor</th><th>Action</th><th>Resource</th><th>Time</th></tr></thead>
              <tbody>
                {audit.map((entry, i) => <tr key={`${entry.action}-${i}`}><td>{entry.actor_id}</td><td>{entry.action}</td><td>{entry.resource_type} {entry.resource_id || ''}</td><td>{new Date(entry.created_at).toLocaleString()}</td></tr>)}
                {!audit.length && <tr><td className="empty" colSpan="4">No audited events yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </>
  )
}

export function ResearchEvaluationPage() {
  const [payload, setPayload] = useState('')
  const [modelVersion, setModelVersion] = useState('')
  const [result, setResult] = useState(null)
  const [history, setHistory] = useState([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const load = () => api.get('/api/research/evaluations').then(r => setHistory(r.data)).catch(e => setError(e.response?.data?.detail || 'Evaluation history could not be loaded.'))
  useEffect(() => { load() }, [])
  const submit = async e => {
    e.preventDefault(); setBusy(true); setError(''); setResult(null)
    try {
      const body = JSON.parse(payload)
      const { data } = await api.post('/api/research/evaluations', { ...body, model_version: modelVersion })
      setResult(data); load()
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Evaluation could not be completed.')
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <PageHead eyebrow="Research module" title="Model Evaluation" subtitle="Metrics are computed only from supplied, labeled predictions. No evaluation result is fabricated." />
      <div className="analysis-layout">
        <form className="panel analyzer" onSubmit={submit}>
          <div className="panel-head"><div><span>Time-separated evaluation dataset</span><small>Domain-aware split · deduplicated sample fingerprints</small></div></div>
          <label className="evaluation-version">Model/version identifier<input required maxLength="80" value={modelVersion} onChange={e => setModelVersion(e.target.value)} placeholder="e.g. tfidf-logreg-2026-11" /></label>
          <p className="evaluation-help">Provide at least 10 rows as JSON with positive_label and examples. Each example needs a unique SHA-256 sample_id, domain, dataset, split, timestamp, language_group, actual, predicted and positive_probability.</p>
          <div className="sample-chips" role="group" aria-label="Quick sample indicators">
            <span>Quick sample:</span>
            <button type="button" className="sample-chip" onClick={() => { setType('url'); setContent('http://hdfc-kyc-verify.tk/login?otp=required') }}>URL Phish</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('URGENT: Ungal SBI account block aagum! Immediate-ah KYC update pannunga: http://sbi-kyc-update.tk/verify') }}>Tamil-English Smish</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('PayPal account suspended: verify billing immediately at https://paypa1-secure-check.top/login') }}>Brand Lookalike</button>
            <button type="button" className="sample-chip" onClick={() => { setType('message'); setContent('Team standup moved to 10:30 AM IST in conference room B.') }}>Safe Message</button>
          </div>
          <textarea required value={payload} onChange={e => setPayload(e.target.value)} placeholder='{"positive_label":"smish","examples":[...]}' />
          {error && <div className="form-error">{error}</div>}
          <button className="primary-btn" disabled={busy}>{busy ? <LoaderCircle className="spin" size={16} /> : <ClipboardCheck size={16} />} Calculate and save metrics</button>
        </form>
        <section className="panel result-panel">
          <div className="panel-head"><div><span>Evaluation results</span><small>Accuracy · precision · recall · macro-F1 · PR-AUC · calibration · drift</small></div></div>
          {result ? <pre className="metric-output">{JSON.stringify(result, null, 2)}</pre> : <div className="empty-state"><ClipboardCheck size={36} /><h3>No new evaluation</h3><p>Submit validated, time-separated test evidence to calculate metrics.</p></div>}
        </section>
      </div>
      <section className="panel evaluation-history">
        <div className="panel-head"><div><span>Saved evaluation history</span><small>Organization-scoped research results</small></div></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Date</th><th>Model</th><th>Datasets</th><th>Samples</th><th>Accuracy</th><th>Macro-F1</th><th>PR-AUC</th></tr></thead>
            <tbody>
              {history.map(row => <tr key={row.id}><td>{new Date(row.created_at).toLocaleString()}</td><td>{row.model_version}</td><td>{row.datasets.join(', ')}</td><td>{row.metrics.test.sample_count}</td><td>{row.metrics.test.accuracy.toFixed(3)}</td><td>{row.metrics.test.macro_f1.toFixed(3)}</td><td>{row.metrics.test.pr_auc == null ? 'Not available' : row.metrics.test.pr_auc.toFixed(3)}</td></tr>)}
              {!history.length && <tr><td className="empty" colSpan="7">No evaluations have been recorded.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </>
  )
}

export function GenericPage() {
  return <><PageHead eyebrow="SCAMNEX" title="Workspace" subtitle="This module is available through the navigation and can be expanded for specialized workflows." /></>
}
