import { useEffect, useState } from 'react'
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  GitBranch,
  Play,
  ScanSearch,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  UserPlus,
  Wrench,
} from 'lucide-react'
import api from '../services/api'
import pqcMigrationGraphic from '../assets/qs-pqc-migration.svg'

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

function ProjectPicker({ projects, selectedId, onChange }) {
  return (
    <select
      style={{ ...fieldStyle, maxWidth: 320, marginTop: 0 }}
      value={selectedId || ''}
      onChange={(e) => onChange(Number(e.target.value))}
    >
      {projects.length === 0 && <option value="">No projects registered</option>}
      {projects.map((p) => (
        <option key={p.id} value={p.id}>
          #{p.id} — {p.name}
        </option>
      ))}
    </select>
  )
}

export function SecurityScanPage({ projects, selectedProjectId, setSelectedProjectId, onWorkspaceUpdated }) {
  const [running, setRunning] = useState(false)
  const [analysis, setAnalysis] = useState(null)
  const [certs, setCerts] = useState([])
  const [deps, setDeps] = useState([])
  const [jobInfo, setJobInfo] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!selectedProjectId) return
    Promise.all([
      api.get(`/projects/${selectedProjectId}/certificates`).catch(() => ({ data: [] })),
      api.get(`/projects/${selectedProjectId}/dependencies?crypto_only=true`).catch(() => ({ data: [] })),
    ]).then(([c, d]) => {
      setCerts(c.data || [])
      setDeps(d.data || [])
    })
  }, [selectedProjectId])

  const runAnalysis = async () => {
    if (!selectedProjectId) return
    setRunning(true)
    setError('')
    try {
      const res = await api.post(`/projects/${selectedProjectId}/analyze`)
      setAnalysis(res.data)
      onWorkspaceUpdated?.()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to analyze project.')
    } finally {
      setRunning(false)
    }
  }

  const queueBackgroundJob = async () => {
    if (!selectedProjectId) return
    setError('')
    try {
      const res = await api.post(`/jobs/analyze/${selectedProjectId}`)
      setJobInfo(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not queue background job.')
    }
  }

  const risk = analysis?.quantum_risk
  const factorChart = risk
    ? [
        { factor: 'Severity', score: risk.severity },
        { factor: 'Exposure', score: risk.exposure },
        { factor: 'Quantum', score: risk.quantum_impact },
        { factor: 'Criticality', score: risk.business_criticality },
        { factor: 'Cost', score: risk.migration_cost },
      ]
    : []

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">PHASE 3 & 4 · AI/AST SCAN & RISK ENGINE</div>
          <h1>Security Scan & Quantum Risk</h1>
          <p>Run hybrid AST + rule-based crypto detection and 5-factor quantum readiness scoring.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <ProjectPicker projects={projects} selectedId={selectedProjectId} onChange={setSelectedProjectId} />
          <button className="secondary-button" onClick={queueBackgroundJob} disabled={!selectedProjectId}>
            Queue Job
          </button>
          <button className="primary-button" onClick={runAnalysis} disabled={running || !selectedProjectId}>
            <ScanSearch size={16} />
            {running ? 'Analyzing...' : 'Run Analyze'}
          </button>
        </div>
      </section>

      {jobInfo && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <strong>Async Job Queued:</strong> {jobInfo.job_id} ({jobInfo.backend}) · Status: {jobInfo.status}
        </div>
      )}

      {error && <div className="panel" style={{ marginBottom: 16, color: 'var(--red)' }}>{error}</div>}

      {risk && (
        <section className="metrics-grid">
          <div className="metric-card">
            <div className="metric-top"><span className="metric-label">Readiness Score</span><ShieldCheck size={17} color="var(--cyan)" /></div>
            <div className="metric-value">{risk.readiness_score}</div>
            <p className="metric-note">Band: {risk.readiness_band} (Risk {risk.risk_score}/100)</p>
          </div>
          <div className="metric-card">
            <div className="metric-top"><span className="metric-label">Findings</span><ShieldAlert size={17} color="var(--red)" /></div>
            <div className="metric-value">{analysis.total_findings}</div>
            <p className="metric-note">Across {analysis.files_scanned} scanned files</p>
          </div>
          <div className="metric-card">
            <div className="metric-top"><span className="metric-label">Vulnerable Certs</span><FileCode2 size={17} color="var(--yellow)" /></div>
            <div className="metric-value">{risk.vulnerable_certificates}</div>
            <p className="metric-note">Total certs/keys: {certs.length}</p>
          </div>
          <div className="metric-card">
            <div className="metric-top"><span className="metric-label">Crypto Deps</span><Terminal size={17} color="var(--purple)" /></div>
            <div className="metric-value">{deps.length}</div>
            <p className="metric-note">Detected in manifests</p>
          </div>
        </section>
      )}

      {risk && (
        <section className="content-grid" style={{ marginBottom: 18 }}>
          <div className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">5-Factor Risk Breakdown (QS-PQC-ME-102)</h2>
                <p className="panel-subtitle">0.30·Severity + 0.20·Exposure + 0.20·Quantum + 0.15·Criticality + 0.15·Cost</p>
              </div>
            </div>
            <div style={{ width: '100%', height: 170, marginBottom: 12 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={factorChart}>
                  <XAxis dataKey="factor" stroke="#92a0b5" fontSize={11} />
                  <YAxis domain={[0, 100]} stroke="#92a0b5" fontSize={11} />
                  <Tooltip />
                  <Bar dataKey="score" fill="#38d9e6" radius={[5, 5, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="activity-list">
              {[
                ['Severity (30%)', risk.severity],
                ['Exposure (20%)', risk.exposure],
                ['Quantum Impact (20%)', risk.quantum_impact],
                ['Business Criticality (15%)', risk.business_criticality],
                ['Migration Cost (15%)', risk.migration_cost],
              ].map(([label, val]) => (
                <div className="activity-row" key={label}>
                  <div className="activity-main">
                    <strong>{label}</strong>
                    <div style={{ height: 6, background: 'rgba(255,255,255,0.08)', borderRadius: 4, marginTop: 6 }}>
                      <div style={{ width: `${Math.min(100, val)}%`, height: '100%', background: val > 70 ? 'var(--red)' : val > 40 ? 'var(--yellow)' : 'var(--cyan)', borderRadius: 4 }} />
                    </div>
                  </div>
                  <span className="tag tag-cyan">{val}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <div>
                <h2 className="panel-title">Risk Heatmap (Top Affected Files)</h2>
                <p className="panel-subtitle">Files ranked by peak severity and finding count</p>
              </div>
            </div>
            {(risk.file_heatmap || []).length === 0 ? (
              <div className="empty-state">No hot files detected.</div>
            ) : (
              <div className="activity-list">
                {risk.file_heatmap.map((row) => (
                  <div className="activity-row" key={row.file_path}>
                    <div className="activity-main">
                      <strong>{row.file_path}</strong>
                      <span>{row.findings} findings · {(row.algorithms || []).join(', ')}</span>
                    </div>
                    <span className="tag tag-cyan">{row.max_severity_score}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      )}

      <section className="panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Detected Cryptographic Vulnerabilities</h2>
            <p className="panel-subtitle">Rule-based + AST call-graph findings with NIST PQC targets</p>
          </div>
        </div>
        {!analysis ? (
          <div className="empty-state">Select a project and click &ldquo;Run Analyze&rdquo; to inspect vulnerabilities.</div>
        ) : analysis.findings.length === 0 ? (
          <div className="empty-state">No cryptographic vulnerabilities detected.</div>
        ) : (
          <div className="activity-list">
            {analysis.findings.map((f) => (
              <div className="activity-row" key={f.fingerprint} style={{ alignItems: 'flex-start' }}>
                <div className="activity-main">
                  <strong>[{f.severity.toUpperCase()}] {f.rule_id} · {f.title}</strong>
                  <span>{f.file_path}:{f.line_number} · Source: {f.source || 'rule'}</span>
                  <span style={{ display: 'block', marginTop: 4, color: 'var(--cyan)' }}>Evidence: {f.evidence}</span>
                  <span style={{ display: 'block', marginTop: 2 }}>Suggested PQC: {f.suggested_pqc}</span>
                </div>
                <span className="tag tag-green">{f.algorithm}</span>
              </div>
            ))}
          </div>
        )}
      </section>
      <footer className="footer">
        QUANTUM SHIELD · SECURITY SCAN & QUANTUM RISK
      </footer>
    </>
  )
}

export function CallGraphPage({ projects, selectedProjectId, setSelectedProjectId }) {
  const [loading, setLoading] = useState(false)
  const [parseData, setParseData] = useState(null)
  const [cypher, setCypher] = useState('')
  const [syncResult, setSyncResult] = useState(null)
  const [error, setError] = useState('')

  const runParse = async () => {
    if (!selectedProjectId) return
    setLoading(true)
    setError('')
    try {
      const [pRes, cRes] = await Promise.all([
        api.post(`/projects/${selectedProjectId}/parse`),
        api.get(`/projects/${selectedProjectId}/graph?format=cypher`),
      ])
      setParseData(pRes.data)
      setCypher(cRes.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to parse project AST/graph.')
    } finally {
      setLoading(false)
    }
  }

  const syncNeo4j = async () => {
    if (!selectedProjectId) return
    setError('')
    try {
      const res = await api.post(`/projects/${selectedProjectId}/graph/sync`)
      setSyncResult(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Neo4j sync failed.')
    }
  }

  const repo = parseData?.repositories?.[0]

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">PHASE 2 · AST, CFG/DFG & CALL GRAPH</div>
          <h1>AST & Graph Construction</h1>
          <p>Multi-language parser (Python, Java, C, C++, JS, TS), CFG/DFG, and Neo4j Cypher export.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <ProjectPicker projects={projects} selectedId={selectedProjectId} onChange={setSelectedProjectId} />
          <button className="secondary-button" onClick={syncNeo4j} disabled={!selectedProjectId}>
            Sync Neo4j
          </button>
          <button className="primary-button" onClick={runParse} disabled={loading || !selectedProjectId}>
            <GitBranch size={16} />
            {loading ? 'Parsing...' : 'Build AST & Graph'}
          </button>
        </div>
      </section>

      {syncResult && (
        <div className="panel" style={{ marginBottom: 16 }}>
          <strong>Neo4j Sync:</strong> {syncResult.synced ? 'Synced to Neo4j' : syncResult.reason} ({syncResult.node_count} nodes, {syncResult.edge_count} edges)
        </div>
      )}

      {error && <div className="panel" style={{ marginBottom: 16, color: 'var(--red)' }}>{error}</div>}

      {repo && (
        <section className="metrics-grid">
          <div className="metric-card"><div className="metric-top"><span className="metric-label">Files Parsed</span></div><div className="metric-value">{repo.summary.files_parsed}</div></div>
          <div className="metric-card"><div className="metric-top"><span className="metric-label">Functions (Nodes)</span></div><div className="metric-value">{repo.summary.functions}</div></div>
          <div className="metric-card"><div className="metric-top"><span className="metric-label">Calls (Edges)</span></div><div className="metric-value">{repo.summary.calls}</div></div>
          <div className="metric-card"><div className="metric-top"><span className="metric-label">CFG/DFG Files</span></div><div className="metric-value">{repo.summary.files_with_flow_graphs ?? 0}</div></div>
        </section>
      )}

      <section className="content-grid">
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Call Graph Edges</h2>
              <p className="panel-subtitle">Caller functions mapped to resolved targets</p>
            </div>
          </div>
          {!repo ? (
            <div className="empty-state">Click &ldquo;Build AST & Graph&rdquo; to inspect call graph edges.</div>
          ) : (
            <div className="activity-list">
              {(repo.call_graph?.edges || []).slice(0, 25).map((e, i) => (
                <div className="activity-row" key={`${e.from}-${i}`}>
                  <div className="activity-main">
                    <strong>{e.from}</strong>
                    <span>→ {e.resolved || e.to} (line {e.line})</span>
                  </div>
                  <span className="tag tag-cyan">{e.to_node ? 'INTERNAL' : 'LIBRARY'}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Neo4j Cypher Export</h2>
              <p className="panel-subtitle">Ready to import into Neo4j Graph DB</p>
            </div>
          </div>
          <pre style={{ margin: 0, maxHeight: 340, overflow: 'auto', fontSize: 12, color: 'var(--cyan)', whiteSpace: 'pre-wrap' }}>
            {cypher || '// Run Build AST & Graph to generate Cypher statements.'}
          </pre>
        </div>
      </section>
      <footer className="footer">
        QUANTUM SHIELD · AST, CFG/DFG & CALL GRAPH
      </footer>
    </>
  )
}

export function MigrationPage({ projects, selectedProjectId, setSelectedProjectId, onWorkspaceUpdated }) {
  const [busy, setBusy] = useState(false)
  const [impact, setImpact] = useState(null)
  const [migration, setMigration] = useState(null)
  const [validation, setValidation] = useState(null)
  const [codeTab, setCodeTab] = useState('corrected')
  const [copiedPath, setCopiedPath] = useState('')
  const [error, setError] = useState('')

  // Send to GitHub (PR or Issue) state
  const selectedProject = projects.find((p) => p.id === selectedProjectId)
  const defaultGithubUrl = (selectedProject?.repositories?.[0]?.source || '').startsWith('https://github.com/')
    ? selectedProject.repositories[0].source
    : ''
  const [ghUrl, setGhUrl] = useState('')
  const [ghAction, setGhAction] = useState('pr')
  const [ghBranch, setGhBranch] = useState('main')
  const [ghToken, setGhToken] = useState('')
  const [ghTitle, setGhTitle] = useState('')
  const [ghSending, setGhSending] = useState(false)
  const [ghResult, setGhResult] = useState(null)

  // Instant Code Snippet Fixer state
  const [snippetLang, setSnippetLang] = useState('python')
  const [snippetCode, setSnippetCode] = useState(
    'import hashlib\nfrom Crypto.PublicKey import RSA\n\ndef make_key():\n    return RSA.generate(2048)\n\ndef hash_pw(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n',
  )
  const [snippetFix, setSnippetFix] = useState(null)
  const [fixingSnippet, setFixingSnippet] = useState(false)

  const copyText = async (label, text) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedPath(label)
      setTimeout(() => setCopiedPath(''), 2000)
    } catch {
      // Clipboard API unavailable in non-secure context
    }
  }

  const runSnippetFix = async (e) => {
    e.preventDefault()
    setFixingSnippet(true)
    setError('')
    const extMap = { python: 'snippet.py', java: 'Snippet.java', c: 'snippet.c', javascript: 'snippet.js' }
    try {
      const res = await api.post('/refactor/fix-code', {
        path: extMap[snippetLang] || 'snippet.py',
        language: snippetLang,
        content: snippetCode,
      })
      setSnippetFix(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Snippet analysis failed.')
    } finally {
      setFixingSnippet(false)
    }
  }

  const handleSendToGitHub = async (e) => {
    e.preventDefault()
    if (!selectedProjectId) return
    setGhSending(true)
    setError('')
    setGhResult(null)
    try {
      const res = await api.post(`/projects/${selectedProjectId}/github/send`, {
        action: ghAction,
        repo_url: (ghUrl || defaultGithubUrl).trim() || null,
        github_token: ghToken.trim(),
        base_branch: ghBranch.trim() || 'main',
        title: ghTitle.trim() || null,
      })
      setGhResult(res.data)
      onWorkspaceUpdated?.()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to publish to GitHub.')
    } finally {
      setGhSending(false)
    }
  }

  const runImpact = async () => {
    if (!selectedProjectId) return
    setBusy(true); setError('')
    try {
      const res = await api.post(`/projects/${selectedProjectId}/migration-impact`)
      setImpact(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Impact analysis failed.')
    } finally { setBusy(false) }
  }

  const runMigrate = async (apply) => {
    if (!selectedProjectId) return
    setBusy(true); setError('')
    try {
      const res = await api.post(`/projects/${selectedProjectId}/migrate`, { apply, create_pr: apply })
      setMigration(res.data)
      if (apply) onWorkspaceUpdated?.()
    } catch (err) {
      setError(err.response?.data?.detail || 'Migration failed.')
    } finally { setBusy(false) }
  }

  const runValidate = async () => {
    if (!selectedProjectId) return
    setBusy(true); setError('')
    try {
      const res = await api.post(`/projects/${selectedProjectId}/validate`, { run_tests: true })
      setValidation(res.data)
      onWorkspaceUpdated?.()
    } catch (err) {
      setError(err.response?.data?.detail || 'Validation failed.')
    } finally { setBusy(false) }
  }

  const downloadPdf = async () => {
    if (!selectedProjectId) return
    const res = await api.get(`/projects/${selectedProjectId}/report?format=pdf`, { responseType: 'blob' })
    const url = window.URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }))
    const link = document.createElement('a')
    link.href = url
    link.setAttribute('download', `quantum_shield_project_${selectedProjectId}.pdf`)
    document.body.appendChild(link)
    link.click()
    link.remove()
  }

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">PHASE 5 & 6 · PQC REFACTOR, VALIDATION & PDF REPORT</div>
          <h1>PQC Migration & Validation</h1>
          <p>Preview unified diffs, apply PQC wrappers, validate syntax/tests/benchmarks, and export PDF reports.</p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <ProjectPicker projects={projects} selectedId={selectedProjectId} onChange={setSelectedProjectId} />
          <button className="secondary-button" onClick={runImpact} disabled={busy || !selectedProjectId}>Impact</button>
          <button className="secondary-button" onClick={() => runMigrate(false)} disabled={busy || !selectedProjectId}>
            <Wrench size={15} /> Preview Diff
          </button>
          <button className="primary-button" onClick={() => runMigrate(true)} disabled={busy || !selectedProjectId}>
            <Play size={15} /> Apply PQC Refactor
          </button>
          <button className="secondary-button" onClick={runValidate} disabled={busy || !selectedProjectId}>
            <CheckCircle2 size={15} /> Validate
          </button>
          <button className="secondary-button" onClick={downloadPdf} disabled={!selectedProjectId}>
            <Download size={15} /> PDF Report
          </button>
        </div>
      </section>

      {error && <div className="panel" style={{ marginBottom: 16, color: 'var(--red)' }}>{error}</div>}

      {validation && (
        <section className="metrics-grid" style={{ marginBottom: 18 }}>
          <div className="metric-card"><div className="metric-top"><span className="metric-label">Syntax Check</span></div><div className="metric-value">{validation.syntax_ok ? 'PASS' : 'FAIL'}</div><p className="metric-note">{validation.files_checked} files verified</p></div>
          <div className="metric-card"><div className="metric-top"><span className="metric-label">Tests Passed</span></div><div className="metric-value">{validation.tests_passed}</div><p className="metric-note">Failed: {validation.tests_failed}</p></div>
          <div className="metric-card"><div className="metric-top"><span className="metric-label">Findings Reduced</span></div><div className="metric-value">{validation.findings_before} → {validation.findings_after}</div><p className="metric-note">Resolved: {validation.findings_reduced_by}</p></div>
          <div className="metric-card"><div className="metric-top"><span className="metric-label">Benchmark</span></div><div className="metric-value">{validation.benchmark_ms}ms</div><p className="metric-note">Peak memory: {validation.memory_kb} KB</p></div>
        </section>
      )}

      {impact && (
        <section className="panel" style={{ marginBottom: 18 }}>
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Migration Impact Summary</h2>
              <p className="panel-subtitle">
                Affected files: {impact.summary?.affected_file_count ?? 0} · Total findings: {impact.summary?.total_findings ?? 0}
              </p>
            </div>
          </div>
          <div className="activity-list">
            {(impact.files || []).map((f, i) => (
              <div className="activity-row" key={i}>
                <div className="activity-main">
                  <strong>{f.file_path}</strong>
                  <span>{f.finding_count} findings · Callers impacted: {f.dependency_impact?.affected_caller_count ?? 0}</span>
                </div>
                <span className="tag tag-cyan">{f.migration_priority}</span>
              </div>
            ))}
            {(impact.migration_roadmap || []).map((step) => (
              <div className="activity-row" key={`step-${step.step}`}>
                <div className="activity-main">
                  <strong>Step {step.step}</strong>
                  <span>{step.action}</span>
                </div>
                <span className="tag tag-green">ROADMAP</span>
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="panel" style={{ marginBottom: 18 }}>
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Generated Corrected Code & Unified Diffs</h2>
            <p className="panel-subtitle">
              {migration ? `${migration.migrations.length} patch actions (${migration.applied ? 'applied' : 'dry-run'})` : 'Run Preview Diff or Apply PQC Refactor'}
            </p>
          </div>
          {migration && (
            <div style={{ display: 'flex', gap: 6 }}>
              {['corrected', 'diff', 'original'].map((tab) => (
                <button
                  key={tab}
                  type="button"
                  className={codeTab === tab ? 'primary-button' : 'secondary-button'}
                  onClick={() => setCodeTab(tab)}
                >
                  {tab === 'corrected' ? 'Corrected Code' : tab === 'diff' ? 'Unified Diff' : 'Original'}
                </button>
              ))}
            </div>
          )}
        </div>
        {!migration ? (
          <div className="empty-state">
            <img
              src={pqcMigrationGraphic}
              alt="Classical to NIST PQC migration pipeline"
              style={{ width: '100%', maxWidth: 680, borderRadius: 12, marginBottom: 14 }}
            />
            <div>No migration patches generated in this session yet.</div>
          </div>
        ) : (
          <div className="activity-list">
            {(migration.corrected_files || []).map((cf) => (
              <div className="activity-row" key={cf.file_path} style={{ flexDirection: 'column', alignItems: 'stretch' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                  <strong>{cf.file_path} {cf.is_wrapper ? '(PQC Wrapper Module)' : ''}</strong>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    <button
                      type="button"
                      className="secondary-button"
                      onClick={() => copyText(cf.file_path, cf.corrected_code)}
                    >
                      <Copy size={13} />
                      {copiedPath === cf.file_path ? 'Copied!' : 'Copy Fix'}
                    </button>
                    <span className="tag tag-green">{cf.is_wrapper ? 'WRAPPER' : 'FIXED'}</span>
                  </div>
                </div>
                <pre style={{ marginTop: 8, padding: 12, background: 'var(--bg)', borderRadius: 8, fontSize: 11, overflow: 'auto', color: codeTab === 'original' ? 'var(--red)' : 'var(--cyan)', maxHeight: 320 }}>
                  {codeTab === 'diff'
                    ? (cf.patch_diff || cf.corrected_code)
                    : codeTab === 'original'
                      ? (cf.original_code || '// New wrapper file')
                      : cf.corrected_code}
                </pre>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="content-grid" style={{ marginBottom: 18 }}>
        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Send Vulnerability & Fix to GitHub</h2>
              <p className="panel-subtitle">Open a Pull Request with corrected code or report a GitHub Issue on the target repo</p>
            </div>
            <Send size={19} color="var(--cyan)" />
          </div>
          <form onSubmit={handleSendToGitHub}>
            <label>
              Target GitHub Repository URL *
              <input
                style={fieldStyle}
                type="url"
                placeholder="https://github.com/owner/repo"
                value={ghUrl || defaultGithubUrl}
                onChange={(e) => setGhUrl(e.target.value)}
                required
              />
            </label>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginTop: 12 }}>
              <label>
                Request Type
                <select style={fieldStyle} value={ghAction} onChange={(e) => setGhAction(e.target.value)}>
                  <option value="pr">Open Pull Request (Push Fix)</option>
                  <option value="issue">Create GitHub Issue (Report Problem + Fix)</option>
                </select>
              </label>
              <label>
                Base Branch
                <input style={fieldStyle} value={ghBranch} onChange={(e) => setGhBranch(e.target.value)} />
              </label>
            </div>
            <label style={{ display: 'block', marginTop: 12 }}>
              Title (optional)
              <input
                style={fieldStyle}
                placeholder="Quantum Shield: PQC Vulnerability Report & Fix"
                value={ghTitle}
                onChange={(e) => setGhTitle(e.target.value)}
              />
            </label>
            <label style={{ display: 'block', marginTop: 12 }}>
              GitHub Personal Access Token (PAT) *
              <input
                style={fieldStyle}
                type="password"
                placeholder="ghp_... (used for this request only, not stored)"
                value={ghToken}
                onChange={(e) => setGhToken(e.target.value)}
                required
              />
            </label>
            {ghResult && (
              <div className="panel" style={{ marginTop: 12, borderColor: 'var(--green)' }}>
                <strong style={{ color: 'var(--green)' }}>{ghResult.message}</strong>
                <div style={{ marginTop: 6 }}>
                  <a href={ghResult.url} target="_blank" rel="noreferrer" style={{ color: 'var(--cyan)', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    Open on GitHub <ExternalLink size={14} />
                  </a>
                </div>
              </div>
            )}
            <button className="primary-button" type="submit" disabled={ghSending || !selectedProjectId} style={{ marginTop: 14 }}>
              <Send size={15} />
              {ghSending ? 'Sending to GitHub...' : ghAction === 'pr' ? 'Push Fix & Open Pull Request' : 'Send Vulnerability Issue to GitHub'}
            </button>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Instant Code Fixer</h2>
              <p className="panel-subtitle">Paste any vulnerable snippet to find issues and get corrected code immediately</p>
            </div>
            <Wrench size={19} color="var(--purple)" />
          </div>
          <form onSubmit={runSnippetFix}>
            <label>
              Language
              <select style={fieldStyle} value={snippetLang} onChange={(e) => setSnippetLang(e.target.value)}>
                <option value="python">Python</option>
                <option value="java">Java</option>
                <option value="c">C</option>
                <option value="javascript">JavaScript</option>
              </select>
            </label>
            <label style={{ display: 'block', marginTop: 10 }}>
              Source Code
              <textarea
                style={{ ...fieldStyle, minHeight: 130, fontFamily: 'monospace', fontSize: 12 }}
                value={snippetCode}
                onChange={(e) => setSnippetCode(e.target.value)}
                required
              />
            </label>
            <button className="primary-button" type="submit" disabled={fixingSnippet} style={{ marginTop: 12 }}>
              <ScanSearch size={15} />
              {fixingSnippet ? 'Fixing...' : 'Find Vulnerabilities & Fix'}
            </button>
          </form>
          {snippetFix && (
            <div style={{ marginTop: 14 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <strong>Corrected Code ({snippetFix.total_findings} vulnerabilities fixed)</strong>
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => copyText('snippet', snippetFix.corrected_code)}
                >
                  <Copy size={13} />
                  {copiedPath === 'snippet' ? 'Copied!' : 'Copy'}
                </button>
              </div>
              <pre style={{ padding: 10, background: 'var(--bg)', borderRadius: 8, fontSize: 11, overflow: 'auto', color: 'var(--green)', maxHeight: 220 }}>
                {snippetFix.corrected_code}
              </pre>
            </div>
          )}
        </div>
      </section>
      <footer className="footer">
        QUANTUM SHIELD · PQC MIGRATION & VALIDATION
      </footer>
    </>
  )
}

export function SettingsPage({ backendStatus = 'online' }) {
  const [users, setUsers] = useState([])
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [role, setRole] = useState('analyst')
  const [msg, setMsg] = useState('')

  const loadUsers = () => api.get('/users').then((r) => setUsers(r.data || [])).catch(() => {})
  useEffect(() => { loadUsers() }, [])

  const createUser = async (e) => {
    e.preventDefault()
    setMsg('')
    try {
      await api.post('/users', { name, email, role })
      setName(''); setEmail('')
      setMsg('User added.')
      loadUsers()
    } catch (err) {
      setMsg(err.response?.data?.detail || 'Could not add user.')
    }
  }

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">TEAM & PLATFORM SETTINGS</div>
          <h1>Users & Configuration</h1>
          <p>Manage team analyst roles and review backend API configuration.</p>
        </div>
      </section>

      <section className="content-grid">
        <div className="panel">
          <div className="panel-header"><h2 className="panel-title">Add Team Member</h2></div>
          <form onSubmit={createUser}>
            <label>Name<input style={fieldStyle} value={name} onChange={(e) => setName(e.target.value)} required /></label>
            <label style={{ display: 'block', marginTop: 12 }}>Email<input style={fieldStyle} type="email" value={email} onChange={(e) => setEmail(e.target.value)} required /></label>
            <label style={{ display: 'block', marginTop: 12 }}>Role
              <select style={fieldStyle} value={role} onChange={(e) => setRole(e.target.value)}>
                <option value="analyst">analyst</option>
                <option value="lead">lead</option>
                <option value="admin">admin</option>
              </select>
            </label>
            {msg && <p className="system-caption" style={{ marginTop: 10 }}>{msg}</p>}
            <button className="primary-button" type="submit" style={{ marginTop: 16 }}><UserPlus size={15} /> Create User</button>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header"><h2 className="panel-title">Registered Users ({users.length})</h2></div>
          {users.length === 0 ? (
            <div className="empty-state">No users created yet.</div>
          ) : (
            <div className="activity-list">
              {users.map((u) => (
                <div className="activity-row" key={u.id}>
                  <div className="activity-main"><strong>{u.name}</strong><span>{u.email}</span></div>
                  <span className="tag tag-cyan">{u.role}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      <section className="panel activity-panel">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Backend API Configuration</h2>
            <p className="panel-subtitle">Active endpoint and health status for this Quantum Shield workspace</p>
          </div>
          <span className="tag tag-green">{backendStatus.toUpperCase()}</span>
        </div>
        <div className="activity-list">
          <div className="activity-row">
            <div className="activity-main"><strong>API Base URL</strong><span>{api.defaults.baseURL}</span></div>
            <span className="tag tag-cyan">FASTAPI</span>
          </div>
          <div className="activity-row">
            <div className="activity-main"><strong>Interactive API Docs</strong><span>{api.defaults.baseURL}/docs</span></div>
            <span className="tag tag-cyan">OPENAPI</span>
          </div>
        </div>
      </section>

      <footer className="footer">
        QUANTUM SHIELD · USERS & CONFIGURATION
      </footer>
    </>
  )
}
