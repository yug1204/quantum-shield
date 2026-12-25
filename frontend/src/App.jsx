import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Bar,
  BarChart,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  Activity,
  ArrowUpRight,
  Bell,
  Bot,
  FileCode2,
  FolderGit2,
  GitBranch,
  Globe,
  LayoutDashboard,
  LockKeyhole,
  Plus,
  RefreshCw,
  ScanSearch,
  Settings,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react'

import api from './services/api'
import logoEmblem from './assets/qs-logo-emblem.svg'
import heroBanner from './assets/qs-hero-banner.svg'
import {
  CallGraphPage,
  MigrationPage,
  SecurityScanPage,
  SettingsPage,
} from './components/WorkspacePages'
import { AdvancedToolsPage } from './components/AdvancedToolsPage'
import { AiDevShieldPage } from './components/AiDevShieldPage'
import { WebsiteScannerPage } from './components/WebsiteScannerPage'
import './App.css'

const navigation = [
  { label: 'Dashboard', icon: LayoutDashboard },
  { label: 'Repositories', icon: FolderGit2 },
  { label: 'Website Scanner', icon: Globe },
  { label: 'AI Dev Shield', icon: Bot },
  { label: 'Security Scan', icon: ScanSearch },
  { label: 'Call Graph', icon: GitBranch },
  { label: 'PQC Migration', icon: ShieldCheck },
  { label: 'Advanced Tools', icon: Sparkles },
]

const chartTooltipStyle = {
  background: 'rgba(8, 14, 28, 0.96)',
  border: '1px solid rgba(56, 217, 230, 0.32)',
  borderRadius: 10,
  color: '#eaf1fb',
  fontSize: 12,
  boxShadow: '0 12px 28px rgba(0, 0, 0, 0.6)',
}

const PAGE_SLUGS = {
  Dashboard: 'dashboard',
  Repositories: 'repositories',
  'Website Scanner': 'website-scanner',
  'AI Dev Shield': 'ai-dev-shield',
  'Security Scan': 'security-scan',
  'Call Graph': 'call-graph',
  'PQC Migration': 'pqc-migration',
  'Advanced Tools': 'advanced-tools',
  Settings: 'settings',
}

const SLUG_TO_PAGE = Object.fromEntries(
  Object.entries(PAGE_SLUGS).map(([k, v]) => [v, k]),
)

function readInitialPage() {
  const slug = window.location.hash.replace(/^#/, '').toLowerCase()
  return SLUG_TO_PAGE[slug] || 'Dashboard'
}

function App() {
  const [activePage, setActivePage] = useState(readInitialPage)
  const [showNotifications, setShowNotifications] = useState(false)
  const [projects, setProjects] = useState([])
  const [selectedProjectId, setSelectedProjectId] = useState(null)
  const [dashboardStats, setDashboardStats] = useState(null)
  const [auditHistory, setAuditHistory] = useState(null)
  const [backendStatus, setBackendStatus] = useState('checking')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const navigateTo = useCallback((page) => {
    setActivePage(page)
    setShowNotifications(false)
    const slug = PAGE_SLUGS[page] || 'dashboard'
    if (window.location.hash !== `#${slug}`) {
      window.location.hash = slug
    }
  }, [])

  useEffect(() => {
    const onHash = () => setActivePage(readInitialPage())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const loadDashboard = useCallback(async () => {
    const [healthResponse, projectsResponse, dashRes, histRes] = await Promise.all([
      api.get('/health'),
      api.get('/projects'),
      api.get('/dashboard').catch(() => ({ data: null })),
      api.get('/history').catch(() => ({ data: null })),
    ])
    return { healthResponse, projectsResponse, dashRes, histRes }
  }, [])

  const applyDashboardPayload = useCallback(({ healthResponse, projectsResponse, dashRes, histRes }) => {
    setBackendStatus(healthResponse.data?.status === 'ok' ? 'online' : 'offline')
    const list = Array.isArray(projectsResponse.data) ? projectsResponse.data : []
    setProjects(list)
    setSelectedProjectId((prev) => prev || (list.length > 0 ? list[0].id : null))
    setDashboardStats(dashRes.data)
    setAuditHistory(histRes.data)
  }, [])

  const fetchDashboardData = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const payload = await loadDashboard()
      applyDashboardPayload(payload)
    } catch (err) {
      setBackendStatus('offline')
      setError(
        err.response?.data?.detail ||
          'Unable to connect to the Quantum Shield API.',
      )
    } finally {
      setLoading(false)
    }
  }, [applyDashboardPayload, loadDashboard])

  useEffect(() => {
    let active = true
    loadDashboard()
      .then((payload) => {
        if (active) applyDashboardPayload(payload)
      })
      .catch((err) => {
        if (active) {
          setBackendStatus('offline')
          setError(err.response?.data?.detail || 'Unable to connect to the Quantum Shield API.')
        }
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [applyDashboardPayload, loadDashboard])

  const totalEvents =
    (auditHistory?.risk_history?.length || 0) + (auditHistory?.migrations?.length || 0)

  const statusColor =
    backendStatus === 'online'
      ? 'var(--green)'
      : backendStatus === 'checking'
        ? 'var(--yellow)'
        : 'var(--red)'

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <img src={logoEmblem} alt="Quantum Shield logo" style={{ width: 28, height: 28, borderRadius: 6 }} />
          </div>

          <div className="brand-copy">
            <div className="brand-name">QUANTUM SHIELD</div>
            <div className="brand-subtitle">PQC Intelligence</div>
          </div>
        </div>

        <div className="nav-label">WORKSPACE</div>

        <nav className="nav-list">
          {navigation.map(({ label, icon: Icon }) => (
            <button
              key={label}
              className={`nav-item ${activePage === label ? 'active' : ''}`}
              onClick={() => navigateTo(label)}
            >
              <Icon size={18} />
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <div className="nav-label">PREFERENCES</div>

        <button
          className={`nav-item ${activePage === 'Settings' ? 'active' : ''}`}
          onClick={() => navigateTo('Settings')}
        >
          <Settings size={18} />
          <span>Settings</span>
        </button>

        <div className="sidebar-bottom">
          <div className="system-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
              <div className="system-indicator" style={{ color: statusColor }}>
                <span
                  className="status-dot"
                  style={{
                    background: statusColor,
                    boxShadow: `0 0 12px ${statusColor}`,
                  }}
                />
                API {backendStatus}
              </div>
              <span className={`tag ${backendStatus === 'online' ? 'tag-green' : backendStatus === 'checking' ? 'tag-yellow' : 'tag-red'}`}>
                {backendStatus.toUpperCase()}
              </span>
            </div>

            <p className="system-caption">
              Quantum Shield telemetry & PQC engine
            </p>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">
            <span>Workspace</span>
            <span style={{ opacity: 0.45 }}>/</span>
            <strong>{activePage}</strong>
          </div>

          <div className="topbar-right">
            <span className="topbar-badge">
              <ShieldCheck size={13} />
              NIST PQC · FIPS 203 / 204
            </span>

            <button
              className="icon-button"
              title="Refresh workspace"
              onClick={fetchDashboardData}
              disabled={loading}
            >
              <RefreshCw size={16} />
            </button>

            <button
              className="icon-button"
              title="Audit notifications"
              onClick={() => setShowNotifications((prev) => !prev)}
            >
              <Bell size={17} />
              {totalEvents > 0 && <span className="notif-badge-dot" />}
            </button>

            {showNotifications && (
              <div
                className="panel"
                style={{
                  position: 'absolute',
                  top: 48,
                  right: 0,
                  width: 340,
                  zIndex: 50,
                  padding: 16,
                  background: '#091124',
                  borderColor: 'rgba(56, 217, 230, 0.3)',
                  boxShadow: '0 22px 48px rgba(0, 0, 0, 0.85)',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
                  <strong style={{ fontSize: 13.5 }}>Recent Audit Activity</strong>
                  <span className="tag tag-cyan">{totalEvents} EVENTS</span>
                </div>
                {totalEvents === 0 ? (
                  <p className="system-caption">No scan, migration, or report events yet.</p>
                ) : (
                  <div className="activity-list" style={{ maxHeight: 240, overflowY: 'auto' }}>
                    {(auditHistory?.risk_history || []).slice(0, 4).map((r) => (
                      <div className="activity-row" key={`r-${r.id}`}>
                        <div className="activity-main">
                          <strong>Project #{r.project_id} · Risk {r.risk_score}</strong>
                          <span>Readiness {r.readiness_score} ({r.level})</span>
                        </div>
                      </div>
                    ))}
                    {(auditHistory?.migrations || []).slice(0, 4).map((m) => (
                      <div className="activity-row" key={`m-${m.id}`}>
                        <div className="activity-main">
                          <strong>{m.file_path}</strong>
                          <span>{m.old_crypto} → {m.new_crypto} ({m.status})</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            <div className="avatar">QS</div>
          </div>
        </header>

        <div className="page-view" key={activePage}>
          {activePage === 'Dashboard' ? (
            <Dashboard
              projects={projects}
              dashboardStats={dashboardStats}
              auditHistory={auditHistory}
              loading={loading}
              error={error}
              backendStatus={backendStatus}
              setActivePage={navigateTo}
            />
          ) : activePage === 'Repositories' ? (
            <RepositoriesPage
              projects={projects}
              loading={loading}
              refreshProjects={fetchDashboardData}
              onInspectProject={(pid, isWebsite) => {
                setSelectedProjectId(pid)
                navigateTo(isWebsite ? 'Website Scanner' : 'Security Scan')
              }}
            />
          ) : activePage === 'Website Scanner' ? (
            <WebsiteScannerPage onWorkspaceUpdated={fetchDashboardData} />
          ) : activePage === 'AI Dev Shield' ? (
            <AiDevShieldPage
              projects={projects}
              selectedProjectId={selectedProjectId}
              setSelectedProjectId={setSelectedProjectId}
              onWorkspaceUpdated={fetchDashboardData}
            />
          ) : activePage === 'Security Scan' ? (
            <SecurityScanPage
              projects={projects}
              selectedProjectId={selectedProjectId}
              setSelectedProjectId={setSelectedProjectId}
              onWorkspaceUpdated={fetchDashboardData}
            />
          ) : activePage === 'Call Graph' ? (
            <CallGraphPage
              projects={projects}
              selectedProjectId={selectedProjectId}
              setSelectedProjectId={setSelectedProjectId}
            />
          ) : activePage === 'PQC Migration' ? (
            <MigrationPage
              projects={projects}
              selectedProjectId={selectedProjectId}
              setSelectedProjectId={setSelectedProjectId}
              onWorkspaceUpdated={fetchDashboardData}
            />
          ) : activePage === 'Advanced Tools' ? (
            <AdvancedToolsPage
              projects={projects}
              selectedProjectId={selectedProjectId}
              setSelectedProjectId={setSelectedProjectId}
            />
          ) : (
            <SettingsPage backendStatus={backendStatus} />
          )}
        </div>
      </main>
    </div>
  )
}

function Dashboard({
  projects,
  dashboardStats,
  auditHistory,
  loading,
  error,
  backendStatus,
  setActivePage,
}) {
  const avgReadiness = dashboardStats ? dashboardStats.average_readiness_score : '—'
  const totalVulns = dashboardStats ? dashboardStats.total_open_vulnerabilities : '—'
  const totalMigrations = dashboardStats ? dashboardStats.total_migrations : '—'
  const totalCerts = dashboardStats ? dashboardStats.total_vulnerable_certificates : 0

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">SECURITY OVERVIEW</div>
          <h1>Command Dashboard</h1>
          <p>
            Monitor codebases, live websites, cryptographic exposure, and post-quantum readiness in real time.
          </p>
        </div>

        <div className="action-bar">
          <button
            className="secondary-button"
            onClick={() => setActivePage('AI Dev Shield')}
          >
            <Bot size={16} />
            AI Dev Shield
          </button>
          <button
            className="secondary-button"
            onClick={() => setActivePage('Website Scanner')}
          >
            <Globe size={16} />
            Scan Website
          </button>
          <button
            className="primary-button"
            onClick={() => setActivePage('Repositories')}
          >
            <Plus size={16} />
            Manage Projects
          </button>
        </div>
      </section>

      {error && (
        <div className="alert-banner alert-error">
          <Activity size={17} />
          <span><strong>Backend connection unavailable:</strong> {error}</span>
        </div>
      )}

      <section className="hero-banner">
        <img
          src={heroBanner}
          alt="Quantum Shield post-quantum lattice visualization"
          className="hero-banner-img"
        />
        <div className="hero-banner-body">
          <div className="eyebrow">NIST FIPS 203 / 204 / 205 READINESS</div>
          <h2>Post-Quantum Cryptography Command Center</h2>
          <p>
            Scan GitHub repositories, ZIP archives, and live websites for classical crypto, TLS/PQC gaps, headers, and cookie risks, and generate validated fixes.
          </p>
          <div className="hero-pills">
            <span className="hero-pill">ML-KEM (FIPS 203)</span>
            <span className="hero-pill">ML-DSA (FIPS 204)</span>
            <span className="hero-pill">CycloneDX 1.6 CBOM</span>
            <span className="hero-pill">Passive Web Audit</span>
            <span className="hero-pill">AI Dev Shield</span>
          </div>
        </div>
      </section>

      <section className="metrics-grid">
        <MetricCard
          label="Total Targets"
          value={loading ? '...' : projects.length}
          note={`API ${backendStatus} · Repos & websites`}
          icon={FolderGit2}
          color="var(--cyan)"
        />

        <MetricCard
          label="Quantum Readiness"
          value={loading ? '...' : avgReadiness}
          note="Mean readiness score (0–100)"
          icon={Activity}
          color="var(--green)"
        />

        <MetricCard
          label="PQC Patches"
          value={loading ? '...' : totalMigrations}
          note={`Proposed/applied · Certs: ${totalCerts}`}
          icon={FileCode2}
          color="var(--purple)"
        />

        <MetricCard
          label="Open Vulnerabilities"
          value={loading ? '...' : totalVulns}
          note="Across analyzed targets"
          icon={LockKeyhole}
          color="var(--red)"
        />
      </section>

      <section className="content-grid">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Registered Targets</h2>
              <p className="panel-subtitle">
                Code repositories and live websites tracked in Quantum Shield
              </p>
            </div>

            <span className="tag tag-cyan">
              {projects.length} PROJECTS
            </span>
          </div>

          {loading ? (
            <div className="empty-state">Loading projects...</div>
          ) : projects.length === 0 ? (
            <div className="empty-state">
              No projects found. Import a repository or scan a live website to begin.
            </div>
          ) : (
            <div className="activity-list">
              {projects.slice(0, 5).map((project) => {
                const isWebsite = (project.repositories?.[0]?.source || '').startsWith('website:')
                return (
                  <div className="activity-row" key={project.id}>
                    <div className="activity-symbol">
                      {isWebsite ? <Globe size={18} /> : <FolderGit2 size={18} />}
                    </div>

                    <div className="activity-main">
                      <strong>{project.name}</strong>
                      <span>
                        {isWebsite
                          ? project.repositories[0].source.replace(/^website:/, '')
                          : `${project.repositories?.length || 0} repository source(s)`}
                      </span>
                    </div>

                    <span className={`tag ${isWebsite ? 'tag-purple' : 'tag-green'}`}>
                      {isWebsite ? 'WEBSITE' : 'REPO'}
                    </span>
                  </div>
                )
              })}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Quantum Readiness</h2>
              <p className="panel-subtitle">
                Live posture & validation telemetry
              </p>
            </div>
            <div className="panel-icon-badge">
              <ShieldCheck size={18} color="var(--cyan)" />
            </div>
          </div>

          <div className="risk-score">
            <ReadinessRing
              score={avgReadiness}
              label={dashboardStats?.projects?.[0]?.readiness_band?.toUpperCase() || 'READINESS'}
            />

            <div className="risk-info">
              <h3>{projects.length > 0 ? 'Posture Telemetry Active' : 'Awaiting first scan'}</h3>
              <p>
                {(auditHistory?.reports?.length || 0)} PDF/JSON audit reports · {(auditHistory?.validations?.length || 0)} validation runs recorded.
              </p>
            </div>
          </div>

          <div style={{ marginTop: 14, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              className="secondary-button"
              onClick={() => setActivePage('Security Scan')}
            >
              Open Security Scan
              <ArrowUpRight size={14} />
            </button>
            <button
              className="secondary-button"
              onClick={() => setActivePage('PQC Migration')}
            >
              PQC Migration
              <ArrowUpRight size={14} />
            </button>
          </div>
        </div>
      </section>

      {(dashboardStats?.projects?.length || 0) > 0 && (
        <section className="panel activity-panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Quantum Readiness Across Projects</h2>
              <p className="panel-subtitle">Readiness score (0–100) vs 5-factor risk score per target</p>
            </div>
            <span className="tag tag-cyan">TELEMETRY</span>
          </div>
          <div style={{ width: '100%', height: 230 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dashboardStats.projects}>
                <XAxis dataKey="name" stroke="#8294b0" fontSize={12} />
                <YAxis domain={[0, 100]} stroke="#8294b0" fontSize={12} />
                <Tooltip contentStyle={chartTooltipStyle} cursor={{ fill: 'rgba(56, 217, 230, 0.06)' }} />
                <Legend wrapperStyle={{ fontSize: 12, paddingTop: 6 }} />
                <Bar dataKey="readiness_score" name="Readiness Score" fill="#38d9e6" radius={[6, 6, 0, 0]} />
                <Bar dataKey="risk_score" name="5-Factor Risk" fill="#fb7185" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      )}

      <section className="panel activity-panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Platform Capabilities</h2>
            <p className="panel-subtitle">
              Jump directly into any Quantum Shield analysis or migration module
            </p>
          </div>
        </div>

        <div className="activity-list">
          <ModuleRow
            icon={Bot}
            title="AI Dev Shield (6-Tool Guardrail Suite for AI Web Builders)"
            description="Catch VITE_/NEXT_PUBLIC_ secret leaks, vibe-coded JWT/CORS bugs, missing Supabase RLS, and slopsquatting packages with 1-click AI repair prompts"
            onClick={() => setActivePage('AI Dev Shield')}
          />

          <ModuleRow
            icon={ScanSearch}
            title="Hybrid AST & Rule Cryptographic Detection"
            description="Detect RSA, ECDSA, ECDH, weak hashes, modes, and certificate exposures across 6 languages"
            onClick={() => setActivePage('Security Scan')}
          />

          <ModuleRow
            icon={Globe}
            title="Passive Website Vulnerability & PQC Scanner"
            description="Audit live HTTPS/TLS handshakes, security headers, cookie flags, SRI, and client-side JS crypto"
            onClick={() => setActivePage('Website Scanner')}
          />

          <ModuleRow
            icon={GitBranch}
            title="Multi-Language AST, CFG/DFG & Neo4j Graph"
            description="Explore function call graphs, control/data flow, and export Cypher statements"
            onClick={() => setActivePage('Call Graph')}
          />

          <ModuleRow
            icon={ShieldCheck}
            title="Automated PQC Refactoring & GitHub Publisher"
            description="Preview unified diffs, generate NIST PQC wrappers, validate tests, and send GitHub PRs/Issues"
            onClick={() => setActivePage('PQC Migration')}
          />
        </div>
      </section>

      <footer className="footer">
        QUANTUM SHIELD · SECURITY INTELLIGENCE PLATFORM
      </footer>
    </>
  )
}

function RepositoriesPage({ projects, loading, refreshProjects, onInspectProject }) {
  const [repoUrl, setRepoUrl] = useState('')
  const [branch, setBranch] = useState('')
  const [projectName, setProjectName] = useState('')
  const [githubToken, setGithubToken] = useState('')
  const [zipFile, setZipFile] = useState(null)
  const [zipProjectName, setZipProjectName] = useState('')
  const zipInputRef = useRef(null)
  const [submitting, setSubmitting] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  const handleDeleteProject = async (projectId) => {
    setMessage('')
    setError('')
    try {
      await api.delete(`/projects/${projectId}`)
      setMessage(`Deleted project #${projectId}.`)
      await refreshProjects()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to delete project.')
    }
  }

  const handleGithubSubmit = async (event) => {
    event.preventDefault()
    setSubmitting(true)
    setMessage('')
    setError('')

    try {
      const response = await api.post('/github', {
        repo_url: repoUrl.trim(),
        branch: branch.trim() || null,
        project_name: projectName.trim() || null,
        github_token: githubToken.trim() || null,
      })

      setMessage(
        `Repository imported successfully! Repository ID: ${response.data.id}`,
      )

      setRepoUrl('')
      setBranch('')
      setProjectName('')
      setGithubToken('')

      await refreshProjects()
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          'GitHub repository import failed. Please check the URL and try again.',
      )
    } finally {
      setSubmitting(false)
    }
  }

  const handleZipSubmit = async (event) => {
    event.preventDefault()

    if (!zipFile) {
      setError('Please select a ZIP file first.')
      return
    }

    setSubmitting(true)
    setMessage('')
    setError('')

    try {
      const formData = new FormData()
      formData.append('file', zipFile)

      const response = await api.post('/upload', formData, {
        params: {
          project_name: zipProjectName.trim() || undefined,
        },
        headers: {
          'Content-Type': 'multipart/form-data',
        },
      })

      setMessage(
        `ZIP repository imported successfully! Repository ID: ${response.data.id}`,
      )

      setZipFile(null)
      setZipProjectName('')
      if (zipInputRef.current) zipInputRef.current.value = ''

      await refreshProjects()
    } catch (err) {
      setError(
        err.response?.data?.detail ||
          'ZIP upload failed. Please check the file and try again.',
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">PHASE 1 · DATA INGESTION PIPELINE</div>
          <h1>Repositories</h1>
          <p>Import GitHub repositories or ZIP archives for deep cryptographic, certificate, and dependency scanning.</p>
        </div>

        <button
          className="secondary-button"
          onClick={refreshProjects}
          disabled={loading}
        >
          <RefreshCw size={15} />
          Refresh
        </button>
      </section>

      {message && (
        <div className="alert-banner alert-success">
          <ShieldCheck size={18} />
          <span>{message}</span>
        </div>
      )}

      {error && (
        <div className="alert-banner alert-error">
          <Activity size={18} />
          <span>{error}</span>
        </div>
      )}

      <section className="content-grid-equal">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Import from GitHub</h2>
              <p className="panel-subtitle">
                Shallow-clone a public or private GitHub repository with automatic manifest & X.509 extraction
              </p>
            </div>
            <div className="panel-icon-badge">
              <GitBranch size={19} color="var(--cyan)" />
            </div>
          </div>

          <form onSubmit={handleGithubSubmit}>
            <label className="qs-label">
              Repository URL *
              <input
                className="qs-field"
                type="url"
                placeholder="https://github.com/owner/repository"
                value={repoUrl}
                onChange={(event) => setRepoUrl(event.target.value)}
                required
              />
            </label>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginTop: 14 }}>
              <label className="qs-label">
                Branch (optional)
                <input
                  className="qs-field"
                  type="text"
                  placeholder="main"
                  value={branch}
                  onChange={(event) => setBranch(event.target.value)}
                />
              </label>

              <label className="qs-label">
                Project Name (optional)
                <input
                  className="qs-field"
                  type="text"
                  placeholder="My Quantum Project"
                  value={projectName}
                  onChange={(event) => setProjectName(event.target.value)}
                />
              </label>
            </div>

            <label className="qs-label" style={{ marginTop: 14 }}>
              GitHub Personal Access Token (optional — only needed for private repos)
              <input
                className="qs-field"
                type="password"
                placeholder="ghp_... or github_pat_... (never stored)"
                value={githubToken}
                onChange={(event) => setGithubToken(event.target.value)}
                autoComplete="off"
              />
            </label>

            <button
              className="primary-button"
              type="submit"
              disabled={submitting}
              style={{ marginTop: 20 }}
            >
              <GitBranch size={16} />
              {submitting ? 'Importing...' : 'Import Repository'}
            </button>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Upload ZIP Archive</h2>
              <p className="panel-subtitle">
                Inspect a local source archive with zip-slip & size-limit protection
              </p>
            </div>
            <div className="panel-icon-badge" style={{ borderColor: 'rgba(167, 139, 250, 0.3)', background: 'rgba(167, 139, 250, 0.1)' }}>
              <Upload size={19} color="var(--purple)" />
            </div>
          </div>

          <form onSubmit={handleZipSubmit}>
            <label className="qs-label">
              ZIP Archive *
              <input
                ref={zipInputRef}
                className="qs-field"
                type="file"
                accept=".zip,application/zip"
                onChange={(event) =>
                  setZipFile(event.target.files?.[0] || null)
                }
                required
              />
            </label>

            {zipFile && (
              <p className="system-caption" style={{ marginTop: 8, color: 'var(--cyan)' }}>
                Selected archive: {zipFile.name}
              </p>
            )}

            <label className="qs-label" style={{ marginTop: 14 }}>
              Project Name (optional)
              <input
                className="qs-field"
                type="text"
                placeholder="My Uploaded Project"
                value={zipProjectName}
                onChange={(event) =>
                  setZipProjectName(event.target.value)
                }
              />
            </label>

            <button
              className="primary-button"
              type="submit"
              disabled={submitting || !zipFile}
              style={{ marginTop: 20 }}
            >
              <Upload size={16} />
              {submitting ? 'Uploading...' : 'Upload Repository'}
            </button>
          </form>
        </div>
      </section>

      <section className="panel activity-panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Registered Projects</h2>
            <p className="panel-subtitle">
              Repositories and website targets stored in the Quantum Shield database
            </p>
          </div>

          <span className="tag tag-cyan">
            {projects.length} PROJECTS
          </span>
        </div>

        {loading ? (
          <div className="empty-state">Loading projects...</div>
        ) : projects.length === 0 ? (
          <div className="empty-state">
            No registered projects yet. Import a GitHub repository or upload a ZIP archive above.
          </div>
        ) : (
          <div className="activity-list">
            {projects.map((project) => {
              const firstSource = project.repositories?.[0]?.source || ''
              const isWebsite = firstSource.startsWith('website:')
              return (
                <div
                  className="activity-row"
                  key={project.id}
                  style={{ alignItems: 'center', flexWrap: 'wrap' }}
                >
                  <div className="activity-symbol">
                    {isWebsite ? <Globe size={18} /> : <FolderGit2 size={18} />}
                  </div>

                  <div
                    className="activity-main"
                    onClick={() => onInspectProject(project.id, isWebsite)}
                    style={{ cursor: 'pointer' }}
                    title={isWebsite ? 'Open Website Scanner' : 'Open Security Scan'}
                  >
                    <strong>{project.name} <span style={{ display: 'inline', fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--muted)', fontWeight: 400 }}>#{project.id}</span></strong>

                    {(project.repositories || []).map((repo) => (
                      <span key={repo.id} style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                        {repo.source}
                        {repo.branch ? ` · branch: ${repo.branch}` : ''}
                        {repo.commit_sha ? ` · sha: ${repo.commit_sha.slice(0, 8)}` : ''}
                      </span>
                    ))}
                  </div>

                  <div className="action-bar">
                    <span className={`tag ${isWebsite ? 'tag-purple' : 'tag-green'}`}>
                      {isWebsite ? 'WEBSITE' : 'REGISTERED'}
                    </span>
                    <button
                      className="secondary-button"
                      onClick={() => onInspectProject(project.id, isWebsite)}
                    >
                      <ScanSearch size={14} />
                      {isWebsite ? 'Open Scanner' : 'Scan'}
                    </button>
                    <button
                      className="secondary-button danger-button"
                      onClick={() => handleDeleteProject(project.id)}
                      title="Delete project"
                    >
                      <Trash2 size={14} />
                      Delete
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </section>

      <footer className="footer">
        QUANTUM SHIELD · REPOSITORY MANAGEMENT
      </footer>
    </>
  )
}

function ReadinessRing({ score, label }) {
  const numeric = typeof score === 'number' ? Math.max(0, Math.min(100, score)) : 0
  const radius = 50
  const circumference = 2 * Math.PI * radius
  const dashOffset = circumference * (1 - numeric / 100)
  const strokeColor =
    typeof score !== 'number'
      ? '#38d9e6'
      : numeric >= 75
        ? '#36d6a0'
        : numeric >= 45
          ? '#fbbf24'
          : '#fb7185'

  return (
    <div className="readiness-gauge">
      <svg width="126" height="126" viewBox="0 0 126 126">
        <circle
          cx="63"
          cy="63"
          r={radius}
          fill="none"
          stroke="rgba(148, 163, 184, 0.14)"
          strokeWidth="10"
        />
        <circle
          cx="63"
          cy="63"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={typeof score === 'number' ? dashOffset : circumference * 0.75}
          style={{
            transition: 'stroke-dashoffset 0.6s cubic-bezier(0.16, 1, 0.3, 1)',
            filter: `drop-shadow(0 0 8px ${strokeColor}66)`,
          }}
        />
      </svg>
      <div className="readiness-gauge-center">
        <strong style={{ color: typeof score === 'number' ? strokeColor : 'var(--text)' }}>
          {score}
        </strong>
        <span>{label}</span>
      </div>
    </div>
  )
}

function MetricCard({ label, value, note, icon: Icon, color }) {
  return (
    <div className="metric-card" style={{ '--card-accent': color }}>
      <div className="metric-top">
        <span className="metric-label">{label}</span>
        <span
          className="metric-icon"
          style={{
            color,
            borderColor: `color-mix(in srgb, ${color} 32%, transparent)`,
            background: `color-mix(in srgb, ${color} 13%, transparent)`,
          }}
        >
          <Icon size={18} />
        </span>
      </div>

      <div className="metric-value">{value}</div>
      <p className="metric-note">{note}</p>
    </div>
  )
}

function ModuleRow({ icon: Icon, title, description, onClick }) {
  return (
    <div
      className="activity-row"
      onClick={onClick}
      style={{ cursor: onClick ? 'pointer' : 'default' }}
    >
      <div className="activity-symbol">
        <Icon size={18} />
      </div>

      <div className="activity-main">
        <strong>{title}</strong>
        <span>{description}</span>
      </div>

      <span className="tag tag-cyan">
        OPEN <ArrowUpRight size={12} />
      </span>
    </div>
  )
}

export default App
