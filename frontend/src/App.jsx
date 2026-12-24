
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  Activity,
  Bell,
  LayoutDashboard,
  FolderGit2,
  ScanSearch,
  GitBranch,
  Settings,
  Plus,
  RefreshCw,
  ShieldCheck,
  FileCode2,
  LockKeyhole,
  ArrowUpRight,
  Upload,
  Sparkles,
  Globe,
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
import { WebsiteScannerPage } from './components/WebsiteScannerPage'
import './App.css'

const navigation = [
  { label: 'Dashboard', icon: LayoutDashboard },
  { label: 'Repositories', icon: FolderGit2 },
  { label: 'Website Scanner', icon: Globe },
  { label: 'Security Scan', icon: ScanSearch },
  { label: 'Call Graph', icon: GitBranch },
  { label: 'PQC Migration', icon: ShieldCheck },
  { label: 'Advanced Tools', icon: Sparkles },
]

const inputStyle = {
  width: '100%',
  padding: '12px 14px',
  marginTop: 7,
  border: '1px solid var(--border)',
  borderRadius: 8,
  background: 'var(--bg)',
  color: 'var(--text)',
  outline: 'none',
}

const PAGE_SLUGS = {
  Dashboard: 'dashboard',
  Repositories: 'repositories',
  'Website Scanner': 'website-scanner',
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

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <img src={logoEmblem} alt="Quantum Shield logo" style={{ width: 28, height: 28, borderRadius: 6 }} />
          </div>

          <div className="brand-copy">
            <div className="brand-name">QUANTUM SHIELD</div>
            <div className="brand-subtitle">Security Intelligence</div>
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
            <div className="system-indicator">
              <span
                className="status-dot"
                style={{
                  background:
                    backendStatus === 'online'
                      ? 'var(--green)'
                      : backendStatus === 'checking'
                        ? 'var(--yellow)'
                        : 'var(--red)',
                }}
              />
              API {backendStatus}
            </div>

            <p className="system-caption">
              Quantum Shield backend connection
            </p>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="breadcrumb">
            Workspace / <strong>{activePage}</strong>
          </div>

          <div className="topbar-right" style={{ position: 'relative' }}>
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
            </button>

            {showNotifications && (
              <div
                className="panel"
                style={{
                  position: 'absolute',
                  top: 46,
                  right: 0,
                  width: 320,
                  zIndex: 30,
                  padding: 14,
                  boxShadow: '0 14px 32px rgba(0, 0, 0, 0.45)',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <strong style={{ fontSize: 13 }}>Recent Audit Activity</strong>
                  <span className="tag tag-cyan">
                    {(auditHistory?.risk_history?.length || 0) + (auditHistory?.migrations?.length || 0)} EVENTS
                  </span>
                </div>
                {((auditHistory?.risk_history?.length || 0) + (auditHistory?.migrations?.length || 0)) === 0 ? (
                  <p className="system-caption">No scan, migration, or report events yet.</p>
                ) : (
                  <div className="activity-list" style={{ maxHeight: 220, overflowY: 'auto' }}>
                    {(auditHistory?.risk_history || []).slice(0, 4).map((r) => (
                      <div className="activity-row" key={`r-${r.id}`}>
                        <div className="activity-main">
                          <strong>Project #{r.project_id} Risk: {r.risk_score}</strong>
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
            onInspectProject={(pid) => {
              setSelectedProjectId(pid)
              navigateTo('Security Scan')
            }}
          />
        ) : activePage === 'Website Scanner' ? (
          <WebsiteScannerPage onWorkspaceUpdated={fetchDashboardData} />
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
          <h1>Dashboard</h1>
          <p>
            Monitor repositories, cryptographic risks and quantum readiness.
          </p>
        </div>

        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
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
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="system-indicator" style={{ color: 'var(--red)' }}>
            <Activity size={16} />
            Backend connection unavailable
          </div>
          <p className="system-caption">{error}</p>
        </div>
      )}

      <section
        className="panel"
        style={{
          marginBottom: 20,
          padding: 0,
          overflow: 'hidden',
          position: 'relative',
          minHeight: 170,
          display: 'flex',
          alignItems: 'center',
        }}
      >
        <img
          src={heroBanner}
          alt="Quantum Shield post-quantum lattice visualization"
          style={{
            position: 'absolute',
            inset: 0,
            width: '100%',
            height: '100%',
            objectFit: 'cover',
            opacity: 0.9,
          }}
        />
        <div style={{ position: 'relative', zIndex: 1, padding: '24px 28px', maxWidth: 520 }}>
          <div className="eyebrow">NIST FIPS 203 / 204 / 205 READINESS</div>
          <h2 style={{ fontSize: 20, marginBottom: 6 }}>Post-Quantum Cryptography Command Center</h2>
          <p style={{ color: 'var(--muted)', fontSize: 12, lineHeight: 1.5 }}>
            Scan GitHub repositories, ZIP archives, and live websites for classical crypto, TLS/PQC gaps, headers, and cookie risks, and generate validated fixes.
          </p>
        </div>
      </section>

      <section className="metrics-grid">
        <MetricCard
          label="Total Projects"
          value={loading ? '...' : projects.length}
          note={`API ${backendStatus}`}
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
          label="Applied / Planned Migrations"
          value={loading ? '...' : totalMigrations}
          note={`Vulnerable certs: ${totalCerts}`}
          icon={FileCode2}
          color="var(--purple)"
        />

        <MetricCard
          label="Open Vulnerabilities"
          value={loading ? '...' : totalVulns}
          note="Across analyzed repositories"
          icon={LockKeyhole}
          color="var(--red)"
        />
      </section>

      <section className="content-grid">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Project Overview</h2>
              <p className="panel-subtitle">
                Repositories registered with Quantum Shield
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
              No projects found. Add a repository to get started.
            </div>
          ) : (
            <div className="activity-list">
              {projects.slice(0, 5).map((project) => (
                <div className="activity-row" key={project.id}>
                  <div className="activity-symbol">
                    <FolderGit2 size={17} />
                  </div>

                  <div className="activity-main">
                    <strong>{project.name}</strong>
                    <span>
                      {project.repositories?.length || 0} repositories
                    </span>
                  </div>

                  <span className="tag tag-green">REGISTERED</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Quantum Readiness</h2>
              <p className="panel-subtitle">
                Post-quantum migration workspace
              </p>
            </div>
            <ShieldCheck size={19} color="var(--cyan)" />
          </div>

          <div className="risk-score">
            <div className="risk-ring">
              <div className="risk-ring-content">
                <strong>{avgReadiness}</strong>
                <span>{dashboardStats?.projects?.[0]?.readiness_band?.toUpperCase() || 'SCORE'}</span>
              </div>
            </div>

            <div className="risk-info">
              <h3>{projects.length > 0 ? 'Posture Telemetry Active' : 'Awaiting analysis'}</h3>
              <p>
                {(auditHistory?.reports?.length || 0)} PDF/JSON audit reports · {(auditHistory?.validations?.length || 0)} validation runs recorded.
              </p>
            </div>
          </div>

          <div style={{ marginTop: 15 }}>
            <button
              className="secondary-button"
              onClick={() => setActivePage('Security Scan')}
            >
              Open Security Scan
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
              <p className="panel-subtitle">Readiness score (0–100) vs risk score per project</p>
            </div>
          </div>
          <div style={{ width: '100%', height: 220 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dashboardStats.projects}>
                <XAxis dataKey="name" stroke="#92a0b5" fontSize={12} />
                <YAxis domain={[0, 100]} stroke="#92a0b5" fontSize={12} />
                <Tooltip />
                <Bar dataKey="readiness_score" name="Readiness" fill="#38d9e6" radius={[6, 6, 0, 0]} />
                <Bar dataKey="risk_score" name="Risk" fill="#ef4444" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      )}

      <section className="panel activity-panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Analysis Modules</h2>
            <p className="panel-subtitle">
              Available project analysis capabilities
            </p>
          </div>
        </div>

        <div className="activity-list">
          <ModuleRow
            icon={ScanSearch}
            title="Cryptographic Detection"
            description="Identify cryptographic algorithms and potential security risks"
          />

          <ModuleRow
            icon={GitBranch}
            title="Code Structure Analysis"
            description="Explore call graphs, control flow and data flow"
          />

          <ModuleRow
            icon={ShieldCheck}
            title="PQC Migration Impact"
            description="Review affected files, functions and migration priorities"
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
      })

      setMessage(
        `Repository imported successfully! Repository ID: ${response.data.id}`,
      )

      setRepoUrl('')
      setBranch('')
      setProjectName('')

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
          <div className="eyebrow">SOURCE CODE MANAGEMENT</div>
          <h1>Repositories</h1>
          <p>Import, organize and manage your source code projects.</p>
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
        <div
          className="panel"
          style={{
            marginBottom: 20,
            borderColor: 'var(--green)',
            color: 'var(--green)',
          }}
        >
          <div className="system-indicator">
            <ShieldCheck size={17} />
            {message}
          </div>
        </div>
      )}

      {error && (
        <div
          className="panel"
          style={{
            marginBottom: 20,
            borderColor: 'var(--red)',
            color: 'var(--red)',
          }}
        >
          <div className="system-indicator">
            <Activity size={17} />
            {error}
          </div>
        </div>
      )}

      <section className="content-grid">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Import from GitHub</h2>
              <p className="panel-subtitle">
                Clone a public GitHub repository
              </p>
            </div>
            <GitBranch size={22} color="var(--cyan)" />
          </div>

          <form onSubmit={handleGithubSubmit}>
            <label>
              Repository URL *
              <input
                style={inputStyle}
                type="url"
                placeholder="https://github.com/owner/repository"
                value={repoUrl}
                onChange={(event) => setRepoUrl(event.target.value)}
                required
              />
            </label>

            <label style={{ display: 'block', marginTop: 18 }}>
              Branch (optional)
              <input
                style={inputStyle}
                type="text"
                placeholder="main"
                value={branch}
                onChange={(event) => setBranch(event.target.value)}
              />
            </label>

            <label style={{ display: 'block', marginTop: 18 }}>
              Project Name (optional)
              <input
                style={inputStyle}
                type="text"
                placeholder="My Quantum Project"
                value={projectName}
                onChange={(event) => setProjectName(event.target.value)}
              />
            </label>

            <button
              className="primary-button"
              type="submit"
              disabled={submitting}
              style={{ marginTop: 22 }}
            >
              <GitBranch size={16} />
              {submitting ? 'Importing...' : 'Import Repository'}
            </button>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Upload ZIP</h2>
              <p className="panel-subtitle">
                Import a local source code archive
              </p>
            </div>
            <Upload size={21} color="var(--purple)" />
          </div>

          <form onSubmit={handleZipSubmit}>
            <label>
              ZIP Archive *
              <input
                ref={zipInputRef}
                style={inputStyle}
                type="file"
                accept=".zip,application/zip"
                onChange={(event) =>
                  setZipFile(event.target.files?.[0] || null)
                }
                required
              />
            </label>

            {zipFile && (
              <p className="system-caption" style={{ marginTop: 10 }}>
                Selected: {zipFile.name}
              </p>
            )}

            <label style={{ display: 'block', marginTop: 18 }}>
              Project Name (optional)
              <input
                style={inputStyle}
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
              style={{ marginTop: 22 }}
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
              Projects stored in the Quantum Shield database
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
            No registered projects yet. Import a GitHub repository or upload
            a ZIP archive.
          </div>
        ) : (
          <div className="activity-list">
            {projects.map((project) => (
              <div
                className="activity-row"
                key={project.id}
                style={{ alignItems: 'flex-start' }}
              >
                <div className="activity-symbol">
                  <FolderGit2 size={18} />
                </div>

                <div className="activity-main">
                  <strong>{project.name}</strong>

                  <span>Project ID: {project.id}</span>

                  {(project.repositories || []).map((repo) => (
                    <div
                      key={repo.id}
                      style={{ marginTop: 10, fontSize: 12 }}
                    >
                      <div>
                        <strong style={{ fontWeight: 500 }}>
                          {repo.source}
                        </strong>
                      </div>

                      <span>
                        Repository #{repo.id}
                        {repo.branch ? ` · Branch: ${repo.branch}` : ''}
                      </span>

                      {repo.commit_sha && (
                        <span>
                          Commit: {repo.commit_sha.slice(0, 10)}
                        </span>
                      )}
                    </div>
                  ))}
                </div>

                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <button
                    className="secondary-button"
                    onClick={() => onInspectProject(project.id)}
                  >
                    Scan
                  </button>
                  <button
                    className="secondary-button"
                    onClick={() => handleDeleteProject(project.id)}
                  >
                    Delete
                  </button>
                  <span className="tag tag-green">REGISTERED</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <footer className="footer">
        QUANTUM SHIELD · REPOSITORY MANAGEMENT
      </footer>
    </>
  )
}

function MetricCard({ label, value, note, icon: Icon, color }) {
  return (
    <div className="metric-card">
      <div className="metric-top">
        <span className="metric-label">{label}</span>
        <span
          className="metric-icon"
          style={{ color }}
        >
          <Icon size={17} />
        </span>
      </div>

      <div className="metric-value">{value}</div>
      <p className="metric-note">{note}</p>
    </div>
  )
}

function ModuleRow({ icon: Icon, title, description }) {
  return (
    <div className="activity-row">
      <div className="activity-symbol">
        <Icon size={17} />
      </div>

      <div className="activity-main">
        <strong>{title}</strong>
        <span>{description}</span>
      </div>

      <span className="tag tag-cyan">AVAILABLE</span>
    </div>
  )
}

export default App



