import { useState } from 'react'
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  Clock,
  Copy,
  Download,
  FileJson,
  Globe,
  ShieldAlert,
  Terminal,
} from 'lucide-react'
import api from '../services/api'

const chartTooltipStyle = {
  background: 'rgba(8, 14, 28, 0.96)',
  border: '1px solid rgba(167, 139, 250, 0.35)',
  borderRadius: 10,
  color: '#eaf1fb',
  fontSize: 12,
  boxShadow: '0 12px 28px rgba(0, 0, 0, 0.6)',
}

export function AdvancedToolsPage({ projects, selectedProjectId, setSelectedProjectId }) {
  // 1. Live TLS scanner
  const [tlsHost, setTlsHost] = useState('github.com')
  const [tlsPort, setTlsPort] = useState(443)
  const [tlsLoading, setTlsLoading] = useState(false)
  const [tlsResult, setTlsResult] = useState(null)
  const [tlsError, setTlsError] = useState('')

  // 2. Mosca HNDL calculator
  const [shelfLife, setShelfLife] = useState(10)
  const [migTime, setMigTime] = useState(3)
  const [crqcHorizon, setCrqcHorizon] = useState(8)
  const [hndlLoading, setHndlLoading] = useState(false)
  const [hndlResult, setHndlResult] = useState(null)

  // 3. CBOM exporter
  const [cbomData, setCbomData] = useState(null)
  const [cbomLoading, setCbomLoading] = useState(false)

  // 4. CI/CD gate generator
  const [minReadiness, setMinReadiness] = useState(70)
  const [ciLoading, setCiLoading] = useState(false)
  const [ciGate, setCiGate] = useState(null)
  const [toolError, setToolError] = useState('')
  const [copiedKey, setCopiedKey] = useState('')

  const copyText = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedKey(key)
      setTimeout(() => setCopiedKey(''), 2000)
    } catch {
      // Clipboard unavailable
    }
  }

  const runTlsScan = async (e) => {
    e.preventDefault()
    setTlsLoading(true)
    setTlsError('')
    try {
      const res = await api.post('/tools/tls-scan', { host: tlsHost.trim(), port: Number(tlsPort) || 443 })
      setTlsResult(res.data)
    } catch (err) {
      setTlsError(err.response?.data?.detail || 'TLS handshake failed.')
    } finally {
      setTlsLoading(false)
    }
  }

  const runHndl = async (e) => {
    e.preventDefault()
    setHndlLoading(true)
    setToolError('')
    try {
      const res = await api.post('/tools/hndl-calculator', {
        data_shelf_life_years: Number(shelfLife),
        migration_time_years: Number(migTime),
        crqc_horizon_years: Number(crqcHorizon),
      })
      setHndlResult(res.data)
    } catch (err) {
      setToolError(err.response?.data?.detail || 'HNDL calculation failed.')
    } finally {
      setHndlLoading(false)
    }
  }

  const loadCbom = async () => {
    if (!selectedProjectId) return
    setCbomLoading(true)
    setToolError('')
    try {
      const res = await api.get(`/projects/${selectedProjectId}/cbom`)
      setCbomData(res.data)
    } catch (err) {
      setToolError(err.response?.data?.detail || 'CBOM export failed.')
    } finally {
      setCbomLoading(false)
    }
  }

  const downloadCbom = () => {
    if (!cbomData) return
    const blob = new Blob([JSON.stringify(cbomData, null, 2)], { type: 'application/json' })
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.setAttribute('download', `project_${selectedProjectId}_cbom.cyclonedx.json`)
    document.body.appendChild(a)
    a.click()
    a.remove()
  }

  const buildCiGate = async () => {
    setCiLoading(true)
    setToolError('')
    try {
      const proj = projects.find((p) => p.id === selectedProjectId)
      const res = await api.post('/tools/ci-gate', {
        project_name: proj?.name || 'quantum-shield-target',
        min_readiness_score: Number(minReadiness),
        block_quantum_vulnerable: true,
      })
      setCiGate(res.data)
    } catch (err) {
      setToolError(err.response?.data?.detail || 'CI/CD Gate generation failed.')
    } finally {
      setCiLoading(false)
    }
  }

  const hndlChart = hndlResult
    ? [
        { metric: 'Shelf-Life (X)', years: hndlResult.x_data_shelf_life_years },
        { metric: 'Migration (Y)', years: hndlResult.y_migration_time_years },
        { metric: 'Exposure (X+Y)', years: hndlResult.x_plus_y_years },
        { metric: 'CRQC Horizon (Z)', years: hndlResult.z_crqc_horizon_years },
      ]
    : []

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">ENTERPRISE PQC TOOLKIT</div>
          <h1>Advanced Security Tools</h1>
          <p>Live TLS endpoint auditing, Mosca HNDL risk timeline, CycloneDX 1.6 CBOM export, and CI/CD gates.</p>
        </div>
        <select
          className="qs-select qs-select-inline"
          value={selectedProjectId || ''}
          onChange={(e) => setSelectedProjectId(Number(e.target.value))}
        >
          {projects.length === 0 && <option value="">No projects registered</option>}
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              #{p.id} — {p.name}
            </option>
          ))}
        </select>
      </section>

      {toolError && (
        <div className="alert-banner alert-error">
          <ShieldAlert size={17} />
          <span>{toolError}</span>
        </div>
      )}

      <section className="content-grid-equal">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Live TLS / HTTPS PQC Scanner</h2>
              <p className="panel-subtitle">Inspect any live server&apos;s TLS handshake, key exchange, and X.509 certificate</p>
            </div>
            <div className="panel-icon-badge">
              <Globe size={19} color="var(--cyan)" />
            </div>
          </div>
          <form onSubmit={runTlsScan}>
            <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 12 }}>
              <label className="qs-label">
                Hostname
                <input className="qs-field" value={tlsHost} onChange={(e) => setTlsHost(e.target.value)} placeholder="github.com" required />
              </label>
              <label className="qs-label">
                Port
                <input className="qs-field" type="number" value={tlsPort} onChange={(e) => setTlsPort(e.target.value)} min={1} max={65535} />
              </label>
            </div>
            <button className="primary-button" type="submit" disabled={tlsLoading} style={{ marginTop: 16 }}>
              <Globe size={15} />
              {tlsLoading ? 'Scanning TLS...' : 'Scan Live Endpoint'}
            </button>
          </form>
          {tlsError && (
            <div className="alert-banner alert-error" style={{ marginTop: 14, marginBottom: 0 }}>
              <ShieldAlert size={16} />
              <span>{tlsError}</span>
            </div>
          )}
          {tlsResult && (
            <div className="activity-list" style={{ marginTop: 16 }}>
              <div className="activity-row">
                <div className="activity-main">
                  <strong>{tlsResult.host}:{tlsResult.port} · {tlsResult.tls_version}</strong>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                    {tlsResult.cipher_suite} · {tlsResult.certificate.key_algorithm}-{tlsResult.certificate.key_size} ({tlsResult.certificate.expires_in_days}d left)
                  </span>
                </div>
                <span className={`tag ${tlsResult.hndl_vulnerable ? 'tag-red' : 'tag-green'}`}>{tlsResult.status}</span>
              </div>
              {tlsResult.recommendations.map((rec, i) => (
                <div className="activity-row" key={i}>
                  <div className="activity-main"><span>{rec}</span></div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Mosca&apos;s Theorem (HNDL Risk Simulator)</h2>
              <p className="panel-subtitle">Compare X (Data Shelf-Life) + Y (Migration Time) vs Z (Quantum Horizon)</p>
            </div>
            <div className="panel-icon-badge" style={{ borderColor: 'rgba(167, 139, 250, 0.3)', background: 'rgba(167, 139, 250, 0.1)' }}>
              <Clock size={19} color="var(--purple)" />
            </div>
          </div>
          <form onSubmit={runHndl}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12 }}>
              <label className="qs-label">Shelf-Life X (yr)<input className="qs-field" type="number" step="0.5" value={shelfLife} onChange={(e) => setShelfLife(e.target.value)} /></label>
              <label className="qs-label">Migration Y (yr)<input className="qs-field" type="number" step="0.5" value={migTime} onChange={(e) => setMigTime(e.target.value)} /></label>
              <label className="qs-label">CRQC Z (yr)<input className="qs-field" type="number" step="0.5" value={crqcHorizon} onChange={(e) => setCrqcHorizon(e.target.value)} /></label>
            </div>
            <button className="primary-button" type="submit" disabled={hndlLoading} style={{ marginTop: 16 }}>
              <ShieldAlert size={15} />
              {hndlLoading ? 'Calculating...' : 'Calculate HNDL Exposure'}
            </button>
          </form>
          {hndlResult && (
            <div style={{ marginTop: 16 }}>
              <div className="activity-row" style={{ marginBottom: 12 }}>
                <div className="activity-main">
                  <strong>{hndlResult.urgency} (Margin: {hndlResult.margin_years} yrs)</strong>
                  <span>{hndlResult.summary}</span>
                </div>
                <span className={`tag ${hndlResult.hndl_at_risk ? 'tag-red' : 'tag-green'}`}>
                  {hndlResult.hndl_at_risk ? 'AT RISK' : 'SAFE'}
                </span>
              </div>
              <div style={{ width: '100%', height: 155 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={hndlChart}>
                    <XAxis dataKey="metric" stroke="#8294b0" fontSize={11} />
                    <YAxis stroke="#8294b0" fontSize={11} />
                    <Tooltip contentStyle={chartTooltipStyle} cursor={{ fill: 'rgba(167, 139, 250, 0.08)' }} />
                    <Bar dataKey="years" fill="#a78bfa" radius={[5, 5, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      </section>

      {toolError && (
        <div className="alert-banner alert-error">
          <ShieldAlert size={17} />
          <span>{toolError}</span>
        </div>
      )}

      <section className="content-grid-equal">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">CycloneDX 1.6 CBOM Generator</h2>
              <p className="panel-subtitle">Industry-standard Cryptography Bill of Materials for compliance audits</p>
            </div>
            <div className="panel-icon-badge">
              <FileJson size={19} color="var(--cyan)" />
            </div>
          </div>
          <div className="action-bar" style={{ marginBottom: 12 }}>
            <button className="primary-button" onClick={loadCbom} disabled={cbomLoading || !selectedProjectId}>
              <FileJson size={15} />
              {cbomLoading ? 'Generating...' : 'Generate CBOM'}
            </button>
            <button className="secondary-button" onClick={downloadCbom} disabled={!cbomData}>
              <Download size={15} />
              Download JSON
            </button>
          </div>
          <div className="code-window">
            <div className="code-window-bar">
              <span className="code-dots"><i /><i /><i /></span>
              <span>cbom.cyclonedx.json</span>
            </div>
            <pre className="code-pre" style={{ maxHeight: 240 }}>
              {cbomData ? JSON.stringify(cbomData, null, 2) : '// Select a project and click "Generate CBOM" to export CycloneDX 1.6.'}
            </pre>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">CI/CD Quantum Security Gate</h2>
              <p className="panel-subtitle">Generate GitHub Actions & pre-commit checks to block weak crypto in PRs</p>
            </div>
            <div className="panel-icon-badge" style={{ borderColor: 'rgba(54, 214, 160, 0.3)', background: 'rgba(54, 214, 160, 0.1)' }}>
              <Terminal size={19} color="var(--green)" />
            </div>
          </div>
          <div style={{ display: 'flex', gap: 10, alignItems: 'flex-end', flexWrap: 'wrap', marginBottom: 12 }}>
            <label className="qs-label" style={{ flex: 1, minWidth: 180 }}>
              Minimum Readiness Threshold (0–100)
              <input className="qs-field" type="number" min={0} max={100} value={minReadiness} onChange={(e) => setMinReadiness(e.target.value)} />
            </label>
            <button className="primary-button" type="button" onClick={buildCiGate} disabled={ciLoading}>
              <Terminal size={15} />
              {ciLoading ? 'Generating...' : 'Generate Gate'}
            </button>
            {ciGate && (
              <button className="secondary-button" onClick={() => copyText('ci', ciGate.workflow_yaml)}>
                <Copy size={14} />
                {copiedKey === 'ci' ? 'Copied!' : 'Copy YAML'}
              </button>
            )}
          </div>
          <div className="code-window">
            <div className="code-window-bar">
              <span className="code-dots"><i /><i /><i /></span>
              <span>.github/workflows/quantum-shield-gate.yml</span>
            </div>
            <pre className="code-pre" style={{ maxHeight: 240, color: '#6ee7b7' }}>
              {ciGate ? ciGate.workflow_yaml : '// Click "Generate Gate" to build .github/workflows/quantum-shield-gate.yml.'}
            </pre>
          </div>
        </div>
      </section>

      <footer className="footer">
        QUANTUM SHIELD · ADVANCED SECURITY TOOLS
      </footer>
    </>
  )
}
