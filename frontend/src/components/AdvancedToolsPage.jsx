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

const fieldStyle = {
  width: '100%',
  padding: '10px 12px',
  marginTop: 6,
  border: '1px solid var(--border)',
  borderRadius: 8,
  background: 'var(--bg)',
  color: 'var(--text)',
  outline: 'none',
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
  const [hndlResult, setHndlResult] = useState(null)

  // 3. CBOM exporter
  const [cbomData, setCbomData] = useState(null)
  const [cbomLoading, setCbomLoading] = useState(false)

  // 4. CI/CD gate generator
  const [minReadiness, setMinReadiness] = useState(70)
  const [ciGate, setCiGate] = useState(null)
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
    const res = await api.post('/tools/hndl-calculator', {
      data_shelf_life_years: Number(shelfLife),
      migration_time_years: Number(migTime),
      crqc_horizon_years: Number(crqcHorizon),
    })
    setHndlResult(res.data)
  }

  const loadCbom = async () => {
    if (!selectedProjectId) return
    setCbomLoading(true)
    try {
      const res = await api.get(`/projects/${selectedProjectId}/cbom`)
      setCbomData(res.data)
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
    const proj = projects.find((p) => p.id === selectedProjectId)
    const res = await api.post('/tools/ci-gate', {
      project_name: proj?.name || 'quantum-shield-target',
      min_readiness_score: Number(minReadiness),
      block_quantum_vulnerable: true,
    })
    setCiGate(res.data)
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
          style={{ ...fieldStyle, maxWidth: 300, marginTop: 0 }}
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

      <section className="content-grid" style={{ marginBottom: 18 }}>
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Live TLS / HTTPS PQC Scanner</h2>
              <p className="panel-subtitle">Inspect any live server&apos;s TLS handshake, key exchange, and X.509 certificate</p>
            </div>
            <Globe size={20} color="var(--cyan)" />
          </div>
          <form onSubmit={runTlsScan}>
            <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 10 }}>
              <label>
                Hostname
                <input style={fieldStyle} value={tlsHost} onChange={(e) => setTlsHost(e.target.value)} placeholder="github.com" required />
              </label>
              <label>
                Port
                <input style={fieldStyle} type="number" value={tlsPort} onChange={(e) => setTlsPort(e.target.value)} min={1} max={65535} />
              </label>
            </div>
            <button className="primary-button" type="submit" disabled={tlsLoading} style={{ marginTop: 14 }}>
              <Globe size={15} />
              {tlsLoading ? 'Scanning TLS...' : 'Scan Live Endpoint'}
            </button>
          </form>
          {tlsError && <p style={{ color: 'var(--red)', marginTop: 12, fontSize: 12 }}>{tlsError}</p>}
          {tlsResult && (
            <div className="activity-list" style={{ marginTop: 14 }}>
              <div className="activity-row">
                <div className="activity-main">
                  <strong>{tlsResult.host}:{tlsResult.port} · {tlsResult.tls_version}</strong>
                  <span>Cipher: {tlsResult.cipher_suite} · Cert: {tlsResult.certificate.key_algorithm}-{tlsResult.certificate.key_size} ({tlsResult.certificate.expires_in_days}d left)</span>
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
            <Clock size={20} color="var(--purple)" />
          </div>
          <form onSubmit={runHndl}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
              <label>Shelf-Life X (yr)<input style={fieldStyle} type="number" step="0.5" value={shelfLife} onChange={(e) => setShelfLife(e.target.value)} /></label>
              <label>Migration Y (yr)<input style={fieldStyle} type="number" step="0.5" value={migTime} onChange={(e) => setMigTime(e.target.value)} /></label>
              <label>CRQC Z (yr)<input style={fieldStyle} type="number" step="0.5" value={crqcHorizon} onChange={(e) => setCrqcHorizon(e.target.value)} /></label>
            </div>
            <button className="primary-button" type="submit" style={{ marginTop: 14 }}>
              <ShieldAlert size={15} />
              Calculate HNDL Exposure
            </button>
          </form>
          {hndlResult && (
            <div style={{ marginTop: 14 }}>
              <div className="activity-row" style={{ marginBottom: 10 }}>
                <div className="activity-main">
                  <strong>{hndlResult.urgency} (Margin: {hndlResult.margin_years} yrs)</strong>
                  <span>{hndlResult.summary}</span>
                </div>
                <span className={`tag ${hndlResult.hndl_at_risk ? 'tag-red' : 'tag-green'}`}>
                  {hndlResult.hndl_at_risk ? 'AT RISK' : 'SAFE'}
                </span>
              </div>
              <div style={{ width: '100%', height: 150 }}>
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={hndlChart}>
                    <XAxis dataKey="metric" stroke="#92a0b5" fontSize={11} />
                    <YAxis stroke="#92a0b5" fontSize={11} />
                    <Tooltip />
                    <Bar dataKey="years" fill="#a855f7" radius={[5, 5, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="content-grid">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">CycloneDX 1.6 CBOM Generator</h2>
              <p className="panel-subtitle">Industry-standard Cryptography Bill of Materials for compliance audits</p>
            </div>
            <FileJson size={20} color="var(--cyan)" />
          </div>
          <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
            <button className="primary-button" onClick={loadCbom} disabled={cbomLoading || !selectedProjectId}>
              <FileJson size={15} />
              {cbomLoading ? 'Generating...' : 'Generate CBOM'}
            </button>
            <button className="secondary-button" onClick={downloadCbom} disabled={!cbomData}>
              <Download size={15} />
              Download JSON
            </button>
          </div>
          <pre style={{ margin: 0, maxHeight: 240, overflow: 'auto', fontSize: 11, color: 'var(--cyan)', background: 'var(--bg)', padding: 12, borderRadius: 8 }}>
            {cbomData ? JSON.stringify(cbomData, null, 2) : '// Select a project and click "Generate CBOM" to export CycloneDX 1.6.'}
          </pre>
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">CI/CD Quantum Security Gate</h2>
              <p className="panel-subtitle">Generate GitHub Actions & pre-commit checks to block weak crypto in PRs</p>
            </div>
            <Terminal size={20} color="var(--green)" />
          </div>
          <div style={{ display: 'flex', gap: 10, alignItems: 'flex-end', marginBottom: 12 }}>
            <label style={{ flex: 1 }}>
              Minimum Readiness Threshold (0–100)
              <input style={fieldStyle} type="number" min={0} max={100} value={minReadiness} onChange={(e) => setMinReadiness(e.target.value)} />
            </label>
            <button className="primary-button" onClick={buildCiGate}>
              <Terminal size={15} />
              Generate Gate
            </button>
            {ciGate && (
              <button className="secondary-button" onClick={() => copyText('ci', ciGate.workflow_yaml)}>
                <Copy size={14} />
                {copiedKey === 'ci' ? 'Copied!' : 'Copy YAML'}
              </button>
            )}
          </div>
          <pre style={{ margin: 0, maxHeight: 240, overflow: 'auto', fontSize: 11, color: 'var(--green)', background: 'var(--bg)', padding: 12, borderRadius: 8 }}>
            {ciGate ? ciGate.workflow_yaml : '// Click "Generate Gate" to build .github/workflows/quantum-shield-gate.yml.'}
          </pre>
        </div>
      </section>

      <footer className="footer">
        QUANTUM SHIELD · ADVANCED SECURITY TOOLS
      </footer>
    </>
  )
}
