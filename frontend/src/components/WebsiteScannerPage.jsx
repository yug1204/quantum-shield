import { useCallback, useEffect, useState } from 'react'
import {
  Copy,
  Download,
  FileJson,
  Globe,
  LockKeyhole,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react'
import api from '../services/api'
import { fetchAndCopyAiFixPrompt, getPlainEnglishFallback } from '../services/aiPrompt'
import { PlainEnglishCoachBox } from './AiDevShieldPage'

function severityTagClass(sev) {
  const s = (sev || '').toLowerCase()
  if (s === 'critical' || s === 'high') return 'tag-red'
  if (s === 'medium') return 'tag-yellow'
  return 'tag-cyan'
}

function gradeColor(grade) {
  if (!grade) return 'var(--cyan)'
  if (grade.startsWith('A')) return 'var(--green)'
  if (grade === 'B' || grade === 'C') return 'var(--yellow)'
  return 'var(--red)'
}

export function WebsiteScannerPage({ onWorkspaceUpdated }) {
  const [url, setUrl] = useState('')
  const [projectName, setProjectName] = useState('')
  const [saveAsProject, setSaveAsProject] = useState(true)
  const [scanScripts, setScanScripts] = useState(true)
  const [scanning, setScanning] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [activeTab, setActiveTab] = useState('findings')
  const [snippetKind, setSnippetKind] = useState('nginx')
  const [beginnerMode, setBeginnerMode] = useState(false)
  const [copiedKey, setCopiedKey] = useState('')
  const [recentScans, setRecentScans] = useState([])

  const refreshRecent = useCallback(async () => {
    try {
      const res = await api.get('/website/scans')
      setRecentScans(Array.isArray(res.data) ? res.data : [])
    } catch {
      // ignore transient errors
    }
  }, [])

  useEffect(() => {
    let active = true
    api.get('/website/scans')
      .then((res) => {
        if (active) setRecentScans(Array.isArray(res.data) ? res.data : [])
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [])

  const runScan = async (targetUrl, customName) => {
    const clean = (targetUrl ?? url).trim()
    if (!clean) return
    setScanning(true)
    setError('')
    try {
      const res = await api.post('/website/scan', {
        url: clean,
        project_name: (customName ?? projectName).trim() || null,
        save_as_project: saveAsProject,
        scan_scripts: scanScripts,
      })
      setResult(res.data)
      setActiveTab('findings')
      if (saveAsProject) {
        await refreshRecent()
        onWorkspaceUpdated?.()
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Website scan failed. Please check the URL and try again.')
    } finally {
      setScanning(false)
    }
  }

  const handleSubmit = (e) => {
    e.preventDefault()
    void runScan(url, projectName)
  }

  const copyText = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedKey(key)
      setTimeout(() => setCopiedKey(''), 2000)
    } catch {
      // Clipboard unavailable
    }
  }

  const downloadPdf = async (projectId) => {
    const res = await api.get(`/projects/${projectId}/report?format=pdf`, { responseType: 'blob' })
    const blobUrl = window.URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }))
    const link = document.createElement('a')
    link.href = blobUrl
    link.setAttribute('download', `quantum_shield_website_${projectId}.pdf`)
    document.body.appendChild(link)
    link.click()
    link.remove()
  }

  const downloadCbom = async (projectId) => {
    const res = await api.get(`/projects/${projectId}/cbom?download=true`)
    const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: 'application/json' })
    const blobUrl = window.URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = blobUrl
    link.setAttribute('download', `website_${projectId}_cbom.cyclonedx.json`)
    document.body.appendChild(link)
    link.click()
    link.remove()
  }

  const snippetValue = result?.remediation_snippets?.[snippetKind] || ''
  const highOrCritCount = result
    ? (result.severity_counts?.critical || 0) + (result.severity_counts?.high || 0)
    : 0

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">PASSIVE DEFENSIVE AUDIT & PQC READINESS</div>
          <h1>Website Scanner</h1>
          <p>
            Scan any public website for TLS/PQC gaps, missing security headers, insecure cookies, mixed content, missing SRI, and weak client-side JavaScript crypto.
          </p>
        </div>
        <button className="secondary-button" onClick={refreshRecent} disabled={scanning}>
          <RefreshCw size={15} />
          Refresh History
        </button>
      </section>

      <section className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Scan Live Website</h2>
            <p className="panel-subtitle">
              Read-only passive audit (no active exploit payloads). Protected against private/internal IP targets.
            </p>
          </div>
          <div className="panel-icon-badge">
            <Globe size={20} color="var(--cyan)" />
          </div>
        </div>

        <form onSubmit={handleSubmit}>
          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 2fr) minmax(0, 1fr)', gap: 14 }}>
            <label className="qs-label">
              Website URL *
              <input
                className="qs-field"
                type="text"
                placeholder="https://example.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                required
              />
            </label>
            <label className="qs-label">
              Project Name (optional)
              <input
                className="qs-field"
                type="text"
                placeholder="My Production Site"
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
              />
            </label>
          </div>

          <div style={{ display: 'flex', gap: 22, flexWrap: 'wrap', alignItems: 'center', marginTop: 15 }}>
            <label className="qs-checkbox-label">
              <input
                type="checkbox"
                checked={saveAsProject}
                onChange={(e) => setSaveAsProject(e.target.checked)}
              />
              Save to Dashboard & PDF Reports
            </label>
            <label className="qs-checkbox-label">
              <input
                type="checkbox"
                checked={scanScripts}
                onChange={(e) => setScanScripts(e.target.checked)}
              />
              Scan inline & same-origin JS for weak crypto
            </label>
          </div>

          <button className="primary-button" type="submit" disabled={scanning || !url.trim()} style={{ marginTop: 18 }}>
            <Globe size={16} />
            {scanning ? 'Scanning Website...' : 'Scan Website'}
          </button>
        </form>
      </section>

      {error && (
        <div className="alert-banner alert-error">
          <ShieldAlert size={18} />
          <span>{error}</span>
        </div>
      )}

      {result && (
        <>
          <section className="metrics-grid" style={{ marginBottom: 18 }}>
            <div className="metric-card" style={{ '--card-accent': gradeColor(result.grade) }}>
              <div className="metric-top">
                <span className="metric-label">Security Grade</span>
                <span className="metric-icon" style={{ color: gradeColor(result.grade) }}>
                  <ShieldCheck size={18} />
                </span>
              </div>
              <div className="metric-value" style={{ color: gradeColor(result.grade) }}>{result.grade}</div>
              <p className="metric-note">Score: {result.security_score} / 100 · HTTP {result.http_status}</p>
            </div>

            <div className="metric-card" style={{ '--card-accent': 'var(--cyan)' }}>
              <div className="metric-top">
                <span className="metric-label">Quantum Readiness</span>
                <span className="metric-icon" style={{ color: 'var(--cyan)' }}>
                  <LockKeyhole size={18} />
                </span>
              </div>
              <div className="metric-value">{result.quantum_readiness_score}</div>
              <p className="metric-note">Band: {result.readiness_band} (Risk {result.risk_score}/100)</p>
            </div>

            <div className="metric-card" style={{ '--card-accent': 'var(--red)' }}>
              <div className="metric-top">
                <span className="metric-label">Vulnerabilities</span>
                <span className="metric-icon" style={{ color: 'var(--red)', background: 'rgba(251, 113, 133, 0.12)' }}>
                  <ShieldAlert size={18} />
                </span>
              </div>
              <div className="metric-value">{result.total_findings}</div>
              <p className="metric-note">{highOrCritCount} critical/high findings</p>
            </div>

            <div className="metric-card" style={{ '--card-accent': 'var(--purple)' }}>
              <div className="metric-top">
                <span className="metric-label">TLS & Certificate</span>
                <span className="metric-icon" style={{ color: 'var(--purple)', background: 'rgba(167, 139, 250, 0.12)' }}>
                  <Globe size={18} />
                </span>
              </div>
              <div className="metric-value" style={{ fontSize: 24 }}>
                {result.tls ? result.tls.tls_version : 'HTTP Only'}
              </div>
              <p className="metric-note">
                {result.tls?.certificate
                  ? `${result.tls.certificate.key_algorithm}-${result.tls.certificate.key_size} · ${result.tls.hybrid_pqc_kex ? 'Hybrid PQC' : 'Classical KEX'}`
                  : 'No verified TLS certificate'}
              </p>
            </div>
          </section>

          <section className="panel" style={{ marginBottom: 18 }}>
            <div className="panel-header" style={{ flexWrap: 'wrap' }}>
              <div>
                <h2 className="panel-title">Audit Results — {result.final_url}</h2>
                <p className="panel-subtitle">
                  {result.upgraded_to_https ? 'Redirected HTTP → HTTPS · ' : ''}
                  Inline JS scanned: {result.html_audit?.inline_scripts_scanned ?? 0} · External JS scanned: {result.html_audit?.external_scripts_scanned ?? 0}
                </p>
              </div>
              <div className="action-bar">
                <label className="qs-checkbox-label">
                  <input
                    type="checkbox"
                    checked={beginnerMode}
                    onChange={(e) => setBeginnerMode(e.target.checked)}
                  />
                  Beginner Plain-English
                </label>
                {result.findings?.length > 0 && (
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={async () => {
                      await fetchAndCopyAiFixPrompt({
                        projectName: result.final_url || result.host || 'My Website',
                        findings: result.findings,
                      })
                      setCopiedKey('ai-all')
                      setTimeout(() => setCopiedKey(''), 2000)
                    }}
                  >
                    <Sparkles size={14} />
                    {copiedKey === 'ai-all' ? 'Copied AI Prompt!' : 'Copy AI Fix Prompt'}
                  </button>
                )}
                {result.project_id && (
                  <>
                    <button type="button" className="secondary-button" onClick={() => downloadPdf(result.project_id)}>
                      <Download size={14} />
                      Download PDF Audit Report
                    </button>
                    <button type="button" className="secondary-button" onClick={() => downloadCbom(result.project_id)}>
                      <FileJson size={14} />
                      Download CycloneDX CBOM
                    </button>
                  </>
                )}
              </div>
            </div>

            <div className="segmented-tabs" style={{ marginBottom: 18 }}>
              {[
                ['findings', `Findings (${result.total_findings})`],
                ['headers', 'Security Headers & Cookies'],
                ['tls', 'TLS & PQC Cert'],
                ['fixes', 'Fix Configs'],
              ].map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  className={`seg-tab ${activeTab === id ? 'active' : ''}`}
                  onClick={() => setActiveTab(id)}
                >
                  {label}
                </button>
              ))}
            </div>

            {activeTab === 'findings' && (
              result.findings.length === 0 ? (
                <div className="empty-state">No passive vulnerabilities detected.</div>
              ) : (
                <div className="activity-list">
                  {result.findings.map((f) => (
                    <div className="activity-row" key={f.fingerprint} style={{ alignItems: 'flex-start', flexWrap: 'wrap' }}>
                      <div className="activity-main">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 4 }}>
                          <span className={`tag ${severityTagClass(f.severity)}`}>{f.severity.toUpperCase()}</span>
                          <strong>{f.rule_id} · {f.title}</strong>
                          <span className="tag tag-purple">{f.algorithm}</span>
                        </div>
                        <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                          {f.category} · {f.file_path}{f.line_number > 1 ? `:${f.line_number}` : ''}
                        </span>
                        <code className="evidence-chip">{f.evidence}</code>
                        {beginnerMode ? (
                          <PlainEnglishCoachBox plainEnglish={getPlainEnglishFallback(f)} />
                        ) : (
                          <>
                            <span style={{ marginTop: 6 }}>{f.explanation}</span>
                            <span style={{ marginTop: 4, color: 'var(--green)' }}>Fix: {f.recommendation}</span>
                            <span style={{ marginTop: 2 }}>PQC Guidance: {f.suggested_pqc}</span>
                          </>
                        )}
                      </div>
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={async () => {
                          await fetchAndCopyAiFixPrompt({
                            projectName: result.final_url || result.host || 'My Website',
                            findings: [f],
                          })
                          setCopiedKey(f.fingerprint)
                          setTimeout(() => setCopiedKey(''), 2000)
                        }}
                      >
                        <Sparkles size={13} />
                        {copiedKey === f.fingerprint ? 'Copied Prompt!' : 'Copy AI Fix Prompt'}
                      </button>
                    </div>
                  ))}
                </div>
              )
            )}

            {activeTab === 'headers' && (
              <div className="content-grid-equal">
                <div>
                  <h3 style={{ fontSize: 13.5, marginBottom: 12, color: '#f4f8ff' }}>HTTP Security Headers</h3>
                  <div className="activity-list">
                    {(result.headers_audit || []).map((h) => (
                      <div className="activity-row" key={h.header}>
                        <div className="activity-main">
                          <strong>{h.header}</strong>
                          <span style={{ fontFamily: h.value ? 'var(--font-mono)' : 'inherit', fontSize: 11.5 }}>
                            {h.value || h.note}
                          </span>
                        </div>
                        <span className={`tag ${h.status === 'pass' ? 'tag-green' : h.status === 'warn' ? 'tag-yellow' : 'tag-red'}`}>
                          {h.status.toUpperCase()}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 style={{ fontSize: 13.5, marginBottom: 12, color: '#f4f8ff' }}>Cookies & HTML Checks</h3>
                  <div className="activity-list" style={{ marginBottom: 14 }}>
                    {(result.cookies_audit || []).length === 0 ? (
                      <div className="empty-state">No Set-Cookie headers returned.</div>
                    ) : (
                      result.cookies_audit.map((c, idx) => (
                        <div className="activity-row" key={`${c.name}-${idx}`}>
                          <div className="activity-main">
                            <strong style={{ fontFamily: 'var(--font-mono)' }}>{c.name}</strong>
                            <span>Secure: {c.secure ? 'Yes' : 'No'} · HttpOnly: {c.httponly ? 'Yes' : 'No'} · SameSite: {c.samesite || 'None'}</span>
                          </div>
                          <span className={`tag ${c.status === 'pass' ? 'tag-green' : c.status === 'warn' ? 'tag-yellow' : 'tag-red'}`}>
                            {c.status.toUpperCase()}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                  <div className="activity-list">
                    <div className="activity-row">
                      <div className="activity-main"><strong>Mixed Content Items</strong><span>Insecure HTTP assets on HTTPS page</span></div>
                      <span className={`tag ${(result.html_audit?.mixed_content_count || 0) > 0 ? 'tag-red' : 'tag-green'}`}>{result.html_audit?.mixed_content_count ?? 0}</span>
                    </div>
                    <div className="activity-row">
                      <div className="activity-main"><strong>Missing SRI Attributes</strong><span>Cross-origin scripts/styles without integrity hash</span></div>
                      <span className={`tag ${(result.html_audit?.missing_sri_count || 0) > 0 ? 'tag-yellow' : 'tag-green'}`}>{result.html_audit?.missing_sri_count ?? 0}</span>
                    </div>
                    <div className="activity-row">
                      <div className="activity-main"><strong>Insecure HTTP Forms</strong><span>Forms submitting to plaintext HTTP</span></div>
                      <span className={`tag ${(result.html_audit?.insecure_forms_count || 0) > 0 ? 'tag-red' : 'tag-green'}`}>{result.html_audit?.insecure_forms_count ?? 0}</span>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {activeTab === 'tls' && (
              !result.tls ? (
                <div className="empty-state">No TLS handshake data available for this target.</div>
              ) : (
                <div className="activity-list">
                  <div className="activity-row">
                    <div className="activity-main">
                      <strong>Protocol & Cipher Suite</strong>
                      <span style={{ fontFamily: 'var(--font-mono)' }}>{result.tls.tls_version} · {result.tls.cipher_suite} ({result.tls.cipher_bits} bits)</span>
                    </div>
                    <span className={`tag ${result.tls.hybrid_pqc_kex ? 'tag-green' : 'tag-red'}`}>
                      {result.tls.hybrid_pqc_kex ? 'HYBRID PQC KEX' : 'CLASSICAL KEX'}
                    </span>
                  </div>
                  <div className="activity-row">
                    <div className="activity-main"><strong>Certificate Subject</strong><span>{result.tls.certificate.subject}</span></div>
                    <span className="tag tag-cyan">{result.tls.certificate.key_algorithm}-{result.tls.certificate.key_size}</span>
                  </div>
                  <div className="activity-row">
                    <div className="activity-main"><strong>Issuer & Signature Hash</strong><span>{result.tls.certificate.issuer} · Hash: {result.tls.certificate.signature_hash}</span></div>
                    <span className={`tag ${result.tls.certificate.quantum_vulnerable ? 'tag-red' : 'tag-green'}`}>
                      {result.tls.certificate.quantum_vulnerable ? 'SHOR VULNERABLE' : 'PQC SAFE'}
                    </span>
                  </div>
                  <div className="activity-row">
                    <div className="activity-main">
                      <strong>Expiry & SHA-256 Fingerprint</strong>
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>{result.tls.certificate.expires_in_days} days left · {result.tls.certificate.fingerprint_sha256}</span>
                    </div>
                  </div>
                </div>
              )
            )}

            {activeTab === 'fixes' && (
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
                  <div className="segmented-tabs">
                    {[
                      ['nginx', 'Nginx'],
                      ['vercel_json', 'Vercel (vercel.json)'],
                      ['fastapi', 'FastAPI'],
                    ].map(([key, label]) => (
                      <button
                        key={key}
                        type="button"
                        className={`seg-tab ${snippetKind === key ? 'active' : ''}`}
                        onClick={() => setSnippetKind(key)}
                      >
                        <Wrench size={13} />
                        {label}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() => copyText(snippetKind, snippetValue)}
                  >
                    <Copy size={14} />
                    {copiedKey === snippetKind ? 'Copied!' : 'Copy Config'}
                  </button>
                </div>
                <div className="code-window">
                  <div className="code-window-bar">
                    <span className="code-dots"><i /><i /><i /></span>
                    <span>{snippetKind === 'nginx' ? 'nginx.conf' : snippetKind === 'vercel_json' ? 'vercel.json' : 'middleware.py'}</span>
                  </div>
                  <pre className="code-pre" style={{ color: '#6ee7b7' }}>{snippetValue}</pre>
                </div>
              </div>
            )}
          </section>
        </>
      )}

      <section className="panel activity-panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Recent Website Scans</h2>
            <p className="panel-subtitle">Saved passive audits persisted in the Quantum Shield database</p>
          </div>
          <span className="tag tag-cyan">{recentScans.length} SCANS</span>
        </div>

        {recentScans.length === 0 ? (
          <div className="empty-state">No saved website scans yet. Enter a public website URL above to start auditing.</div>
        ) : (
          <div className="activity-list">
            {recentScans.map((s) => (
              <div className="activity-row" key={s.project_id} style={{ flexWrap: 'wrap' }}>
                <div className="activity-symbol">
                  <Globe size={18} />
                </div>
                <div className="activity-main">
                  <strong>{s.name}</strong>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                    {s.url} · Findings: {s.summary?.total_findings ?? 0} · Readiness: {s.readiness_score ?? '—'}
                  </span>
                </div>
                <div className="action-bar">
                  <span className={`tag ${gradeColor(s.summary?.grade) === 'var(--green)' ? 'tag-green' : gradeColor(s.summary?.grade) === 'var(--red)' ? 'tag-red' : 'tag-yellow'}`}>
                    GRADE {s.summary?.grade || '—'}
                  </span>
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() => {
                      setUrl(s.url)
                      setProjectName(s.name)
                      void runScan(s.url, s.name)
                    }}
                    disabled={scanning}
                  >
                    Re-scan
                  </button>
                  <button type="button" className="secondary-button" onClick={() => downloadPdf(s.project_id)}>
                    <Download size={14} />
                    PDF
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <footer className="footer">
        QUANTUM SHIELD · WEBSITE VULNERABILITY & PQC SCANNER
      </footer>
    </>
  )
}
