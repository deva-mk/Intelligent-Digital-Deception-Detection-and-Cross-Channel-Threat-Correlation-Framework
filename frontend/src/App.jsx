import React, { useEffect, useRef, useState } from 'react'
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity, Bell, ChevronLeft, ChevronRight, CircleHelp, Clock3, Database,
  FileText, Fingerprint, Globe2, History, LayoutDashboard,
  LogOut, Menu, Moon, Network, Search, Settings, ShieldAlert,
  ShieldCheck, Sun, Users, X
} from 'lucide-react'
import api from './services/api'
import {
  LoginPage, Dashboard, AnalysisWorkspace, HistoryPage, CampaignPage,
  GraphPage, TimelinePage, BrandsPage, SourcesPage, ReportsPage, ReviewPage,
  SettingsPage, GenericPage, OrganizationPage, ResearchEvaluationPage
} from './pages'

const navItems = [
  ['Dashboard', '/dashboard', LayoutDashboard],
  ['Threat Analysis', '/analysis', ShieldAlert],
  ['URL Intelligence', '/url-intelligence', Globe2],
  ['Message Intelligence', '/message-intelligence', Fingerprint],
  ['Brand Impersonation', '/brands', Users],
  ['Campaign Intelligence', '/campaigns', Activity],
  ['Relationship Graph', '/graph', Network],
  ['Temporal Timeline', '/timeline', Clock3],
  ['Investigation History', '/history', History],
  ['Threat Sources', '/sources', Database],
  ['Evidence & Reports', '/reports', FileText],
  ['Analyst Review', '/review', CircleHelp],
  ['Organization', '/organization', Users, true],
  ['Model Evaluation', '/research', Activity, true],
  ['Settings', '/settings', Settings],
]

function Shell({ children, theme, toggleTheme }) {
  const [collapsed, setCollapsed] = useState(false)
  const [mobileOpen, setMobileOpen] = useState(false)
  const [searchTerm, setSearchTerm] = useState('')
  const [notifyOpen, setNotifyOpen] = useState(false)
  const [notifications, setNotifications] = useState({ pending_reviews: 0, drift_status: 'insufficient_data', items: [] })
  const notifyRef = useRef(null)
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const user = JSON.parse(localStorage.getItem('scamnex_user') || '{}')

  useEffect(() => {
    let active = true
    api.get('/api/notifications')
      .then(({ data }) => { if (active) setNotifications(data) })
      .catch(() => {})
    return () => { active = false }
  }, [pathname])

  useEffect(() => {
    const closeOutside = (event) => {
      if (notifyRef.current && !notifyRef.current.contains(event.target)) {
        setNotifyOpen(false)
      }
    }
    document.addEventListener('mousedown', closeOutside)
    return () => document.removeEventListener('mousedown', closeOutside)
  }, [])

  const submitSearch = (event) => {
    event.preventDefault()
    const query = searchTerm.trim()
    navigate(query ? `/history?q=${encodeURIComponent(query)}` : '/history')
  }

  const logout = () => {
    localStorage.removeItem('scamnex_token')
    localStorage.removeItem('scamnex_user')
    navigate('/login')
  }

  const hasAlerts = notifications.pending_reviews > 0 || notifications.items?.length > 0 || notifications.drift_status === 'alert'

  return (
    <div className={`app-shell ${collapsed ? 'collapsed' : ''}`}>
      <aside className={`sidebar ${mobileOpen ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-mark"><ShieldCheck size={21} /></div>
          <div className="brand-copy"><strong>SCAMNEX</strong><span>SOC Threat Intel</span></div>
          <button type="button" className="sidebar-close" aria-label="Close navigation" onClick={() => setMobileOpen(false)}><X size={18} /></button>
        </div>
        <nav>
          {navItems.filter(([, , , adminOnly]) => !adminOnly || user.role === 'org_admin').map(([label, to, Icon]) => (
            <NavLink key={to} to={to} onClick={() => setMobileOpen(false)} className={({ isActive }) => isActive ? 'active' : ''}>
              <Icon size={18} /><span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <button type="button" className="collapse-btn" aria-label="Toggle sidebar" onClick={() => setCollapsed(v => !v)}>
          {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
        </button>
      </aside>
      <main>
        <header className="topbar">
          <button type="button" className="mobile-menu" aria-label="Open navigation" onClick={() => setMobileOpen(true)}><Menu size={20} /></button>
          <form className="search-box" onSubmit={submitSearch}>
            <Search size={16} />
            <input
              id="global-search"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder="Search domains, URLs, verdicts, SCX IDs..."
              aria-label="Global indicator search"
            />
          </form>
          <div className="top-actions">
            <button
              type="button"
              className="icon-btn"
              title={theme === 'light' ? 'Switch to Obsidian Dark mode' : 'Switch to Crisp Light mode'}
              aria-label={theme === 'light' ? 'Switch to Obsidian Dark mode' : 'Switch to Crisp Light mode'}
              onClick={toggleTheme}
            >
              {theme === 'light' ? <Moon size={17} /> : <Sun size={17} />}
            </button>
            <div className="notify-wrap" ref={notifyRef}>
              <button
                type="button"
                title="Security alerts"
                aria-label="Security alerts"
                className="icon-btn"
                onClick={() => setNotifyOpen(v => !v)}
              >
                <Bell size={18} />
                {hasAlerts && <span className="notify-dot" />}
              </button>
              {notifyOpen && (
                <div className="notify-popover" role="region" aria-label="Recent alerts">
                  <div className="notify-head">
                    <strong>SOC Alerts</strong>
                    <span>{notifications.pending_reviews || 0} pending review</span>
                  </div>
                  {notifications.drift_status === 'alert' && (
                    <button type="button" className="notify-item warn" onClick={() => { setNotifyOpen(false); navigate('/timeline') }}>
                      <strong>Feature distribution drift alert</strong>
                      <small>Inspect 7-day timeline monitoring</small>
                    </button>
                  )}
                  {(notifications.items || []).map(item => (
                    <button
                      type="button"
                      key={item.id}
                      className="notify-item"
                      onClick={() => { setNotifyOpen(false); navigate(`/history?q=${encodeURIComponent(item.analysis_id)}`) }}
                    >
                      <strong>{item.title}</strong>
                      <small>{item.detail}</small>
                    </button>
                  ))}
                  {!notifications.items?.length && notifications.drift_status !== 'alert' && (
                    <p className="notify-empty">No high-severity alerts recorded yet.</p>
                  )}
                </div>
              )}
            </div>
            <div className="profile">
              <div className="avatar">{(user.name || 'A').charAt(0).toUpperCase()}</div>
              <div><strong>{user.name || 'Analyst'}</strong><span>{user.role || 'Security Analyst'}</span></div>
              <button type="button" className="logout" onClick={logout} title="Logout" aria-label="Logout"><LogOut size={16} /></button>
            </div>
          </div>
        </header>
        <div key={pathname} className="content page-transition">{children}</div>
      </main>
    </div>
  )
}

function Protected({ children, theme, toggleTheme }) {
  const token = localStorage.getItem('scamnex_token')
  return token ? <Shell theme={theme} toggleTheme={toggleTheme}><MotionStage>{children}</MotionStage></Shell> : <Navigate to="/login" replace />
}

function MotionStage({ children }) {
  const stage = useRef(null)
  useEffect(() => {
    const root = stage.current
    if (!root) return undefined

    const reveal = 'main .content .page-head, main .content .metric-card, main .content .panel, main .content .campaign-card, main .content .brand-card, main .content .source-card, main .content .setting-card, main .content .result-body, main .content .form-error, main .content .campaign-note, main .content .drift-alert, main .content .performance-monitor, main .content .invite-code, main .content .review-evidence, main .content .table-wrap tbody tr'
    if (!('IntersectionObserver' in window) || !('MutationObserver' in window)) {
      root.querySelectorAll(reveal).forEach(element => element.classList.add('is-visible'))
      return undefined
    }
    const observer = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible')
          observer.unobserve(entry.target)
        }
      })
    }, { threshold: 0.05, rootMargin: '0px 0px -2% 0px' })
    const observed = new WeakSet()

    const observeElements = () => {
      root.querySelectorAll(reveal).forEach((element, index) => {
        if (!element.dataset.motionReady) {
          element.dataset.motionReady = 'true'
          element.classList.add('motion-in')
          element.style.setProperty('--reveal-delay', `${Math.min(index % 5, 4) * 35}ms`)
        }
        if (!observed.has(element)) {
          observed.add(element)
          observer.observe(element)
        }
      })
    }

    observeElements()
    const mutations = new MutationObserver(observeElements)
    mutations.observe(root, { childList: true, subtree: true })
    return () => {
      mutations.disconnect()
      observer.disconnect()
    }
  }, [])

  return <div ref={stage} className="motion-stage">{children}</div>
}

export default function App() {
  const [theme, setTheme] = useState(() => localStorage.getItem('scamnex_theme') || 'light')

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('scamnex_theme', theme)
  }, [theme])

  const toggleTheme = () => setTheme(prev => (prev === 'dark' ? 'light' : 'dark'))

  const animateAction = event => {
    if (!(event.target instanceof Element)) return
    const target = event.target.closest('button:not(:disabled), a, select, [role="button"], .image-upload')
    if (!target || target.getAttribute('aria-disabled') === 'true') return

    const bounds = target.getBoundingClientRect()
    target.style.setProperty('--ripple-x', `${event.clientX - bounds.left}px`)
    target.style.setProperty('--ripple-y', `${event.clientY - bounds.top}px`)
    target.classList.remove('action-ripple')
    void target.offsetWidth
    target.classList.add('action-ripple')
    target.addEventListener('animationend', animationEvent => {
      if (animationEvent.target === target && animationEvent.animationName === 'action-ripple') {
        target.classList.remove('action-ripple')
      }
    }, { once: true })
  }

  return (
    <div className="global-interactions" onClickCapture={animateAction}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/" element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<Protected theme={theme} toggleTheme={toggleTheme}><Dashboard /></Protected>} />
        <Route path="/analysis" element={<Protected theme={theme} toggleTheme={toggleTheme}><AnalysisWorkspace /></Protected>} />
        <Route path="/url-intelligence" element={<Protected theme={theme} toggleTheme={toggleTheme}><AnalysisWorkspace defaultType="url" /></Protected>} />
        <Route path="/message-intelligence" element={<Protected theme={theme} toggleTheme={toggleTheme}><AnalysisWorkspace defaultType="message" /></Protected>} />
        <Route path="/brands" element={<Protected theme={theme} toggleTheme={toggleTheme}><BrandsPage /></Protected>} />
        <Route path="/campaigns" element={<Protected theme={theme} toggleTheme={toggleTheme}><CampaignPage /></Protected>} />
        <Route path="/graph" element={<Protected theme={theme} toggleTheme={toggleTheme}><GraphPage /></Protected>} />
        <Route path="/timeline" element={<Protected theme={theme} toggleTheme={toggleTheme}><TimelinePage /></Protected>} />
        <Route path="/history" element={<Protected theme={theme} toggleTheme={toggleTheme}><HistoryPage /></Protected>} />
        <Route path="/sources" element={<Protected theme={theme} toggleTheme={toggleTheme}><SourcesPage /></Protected>} />
        <Route path="/reports" element={<Protected theme={theme} toggleTheme={toggleTheme}><ReportsPage /></Protected>} />
        <Route path="/review" element={<Protected theme={theme} toggleTheme={toggleTheme}><ReviewPage /></Protected>} />
        <Route path="/organization" element={<Protected theme={theme} toggleTheme={toggleTheme}><OrganizationPage /></Protected>} />
        <Route path="/research" element={<Protected theme={theme} toggleTheme={toggleTheme}><ResearchEvaluationPage /></Protected>} />
        <Route path="/settings" element={<Protected theme={theme} toggleTheme={toggleTheme}><SettingsPage /></Protected>} />
        <Route path="*" element={<Protected theme={theme} toggleTheme={toggleTheme}><GenericPage /></Protected>} />
      </Routes>
    </div>
  )
}
