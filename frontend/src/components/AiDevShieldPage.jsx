import { useState } from 'react'
import {
  Bot,
  CheckCircle2,
  Copy,
  FileCode2,
  KeyRound,
  PackageCheck,
  Rocket,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wand2,
} from 'lucide-react'
import api from '../services/api'
import { buildFallbackPrompt, fetchAndCopyAiFixPrompt } from '../services/aiPrompt'

const VULNERABLE_SAMPLE_FILES = [
  {
    path: '.env',
    content: [
      'VITE_OPENAI_API_KEY=sk-proj-demo9876543210abcdefghijklmno',
      'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.signature12345',
      'DATABASE_URL=postgresql://admin:supersecret@db.example.com:5432/prod',
    ].join('\n'),
  },
  {
    path: 'src/auth_api.py',
    content: [
      'import hashlib',
      'import jwt',
      'from fastapi import FastAPI',
      'from fastapi.middleware.cors import CORSMiddleware',
      '',
      'app = FastAPI()',
      'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)',
      '',
      'JWT_SECRET = "secret"',
      '',
      'def verify_user_token(token: str):',
      '    return jwt.decode(token, options={"verify_signature": False})',
      '',
      'def hash_password(password: str):',
      '    return hashlib.sha256(password.encode()).hexdigest()',
    ].join('\n'),
  },
  {
    path: 'src/client.js',
    content: [
      'import { createClient } from "@supabase/supabase-js"',
      '',
      'export const supabase = createClient(',
      '  import.meta.env.VITE_SUPABASE_URL,',
      '  import.meta.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY',
      ')',
      '',
      'export function saveSession(jwt) {',
      '  localStorage.setItem("access_token", jwt)',
      '}',
    ].join('\n'),
  },
  {
    path: 'supabase/migrations/001_init.sql',
    content: [
      'CREATE TABLE public.profiles (',
      '  id uuid PRIMARY KEY,',
      '  email text NOT NULL,',
      '  plan text DEFAULT \'free\'',
      ');',
      '',
      'CREATE POLICY "Allow all updates" ON public.profiles FOR UPDATE USING (true);',
    ].join('\n'),
  },
  {
    path: 'package.json',
    content: JSON.stringify(
      {
        name: 'my-vibe-coded-saas',
        version: '0.1.0',
        dependencies: {
          react: '^19.0.0',
          crypto: '^1.0.1',
          request: '^2.88.2',
          axois: '^1.7.0',
        },
      },
      null,
      2,
    ),
  },
]

const CLEAN_SAMPLE_FILES = [
  {
    path: '.env.example',
    content: 'DATABASE_URL=\nJWT_SECRET=\nOPENAI_API_KEY=\nSUPABASE_URL=\nVITE_PUBLIC_SUPABASE_ANON_KEY=\n',
  },
  {
    path: 'src/auth_api.py',
    content: [
      'import os',
      'import jwt',
      'from argon2 import PasswordHasher',
      '',
      'ph = PasswordHasher()',
      'JWT_SECRET = os.environ["JWT_SECRET"]',
      '',
      'def verify_user_token(token: str):',
      '    return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])',
      '',
      'def hash_password(password: str):',
      '    return ph.hash(password)',
    ].join('\n'),
  },
  {
    path: 'supabase/migrations/001_init.sql',
    content: [
      'CREATE TABLE public.profiles (',
      '  id uuid PRIMARY KEY,',
      '  user_id uuid NOT NULL',
      ');',
      'ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "Owner read" ON public.profiles FOR SELECT USING (auth.uid() = user_id);',
    ].join('\n'),
  },
  {
    path: 'package.json',
    content: JSON.stringify(
      {
        name: 'clean-ai-web-app',
        version: '1.0.0',
        dependencies: {
          react: '^19.0.0',
          axios: '^1.7.7',
        },
      },
      null,
      2,
    ),
  },
]

const AI_TOOLS = [
  'Cursor / Antigravity',
  'Claude / ChatGPT',
  'Bolt / Lovable',
  'GitHub Copilot',
]

function severityTagClass(sev) {
  const s = (sev || '').toLowerCase()
  if (s === 'critical' || s === 'high') return 'tag-red'
  if (s === 'medium') return 'tag-yellow'
  return 'tag-cyan'
}

export function PlainEnglishCoachBox({ plainEnglish }) {
  if (!plainEnglish) return null
  return (
    <div
      style={{
        marginTop: 8,
        padding: '10px 12px',
        borderRadius: 10,
        background: 'rgba(56, 217, 230, 0.06)',
        border: '1px solid rgba(56, 217, 230, 0.2)',
        display: 'grid',
        gap: 6,
        fontSize: 12.5,
      }}
    >
      <div>
        <strong style={{ color: 'var(--cyan)' }}>What this means: </strong>
        <span style={{ color: '#e2ecfa' }}>{plainEnglish.what_it_means}</span>
      </div>
      <div>
        <strong style={{ color: 'var(--red)' }}>What can go wrong: </strong>
        <span style={{ color: '#e2ecfa' }}>{plainEnglish.what_can_go_wrong}</span>
      </div>
      <div>
        <strong style={{ color: 'var(--green)' }}>2-Minute Fix: </strong>
        <span style={{ color: '#e2ecfa' }}>{plainEnglish.two_minute_fix}</span>
      </div>
    </div>
  )
}

export function AiDevShieldPage({
  projects,
  selectedProjectId,
  setSelectedProjectId,
  onWorkspaceUpdated,
}) {
  const [explainMode, setExplainMode] = useState('beginner')
  const [targetTool, setTargetTool] = useState(AI_TOOLS[0])
  const [verifyRegistry, setVerifyRegistry] = useState(false)
  const [sandboxName, setSandboxName] = useState('My AI Web App')
  const [sandboxFiles, setSandboxFiles] = useState(VULNERABLE_SAMPLE_FILES)
  const [activeFileIdx, setActiveFileIdx] = useState(0)

  const [scanning, setScanning] = useState(false)
  const [report, setReport] = useState(null)
  const [masterPromptOverride, setMasterPromptOverride] = useState('')
  const [activeTab, setActiveTab] = useState('findings')
  const [categoryFilter, setCategoryFilter] = useState('all')
  const [copiedKey, setCopiedKey] = useState('')
  const [error, setError] = useState('')

  const markCopied = (key) => {
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(''), 2000)
  }

  const copyRawText = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text)
      markCopied(key)
    } catch {
      // Clipboard API unavailable
    }
  }

  const runProjectScan = async () => {
    if (!selectedProjectId) return
    setScanning(true)
    setError('')
    setMasterPromptOverride('')
    try {
      const res = await api.post(`/projects/${selectedProjectId}/ai-shield`, {
        verify_registry: verifyRegistry,
      })
      setReport(res.data)
      setActiveTab('findings')
      setCategoryFilter('all')
      onWorkspaceUpdated?.()
    } catch (err) {
      setError(err.response?.data?.detail || 'AI Dev Shield project scan failed.')
    } finally {
      setScanning(false)
    }
  }

  const runQuickSandboxScan = async () => {
    setScanning(true)
    setError('')
    setMasterPromptOverride('')
    try {
      const res = await api.post('/ai-shield/quick-scan', {
        project_name: sandboxName.trim() || 'My AI Web App',
        files: sandboxFiles,
        verify_registry: verifyRegistry,
      })
      setReport(res.data)
      setActiveTab('findings')
      setCategoryFilter('all')
    } catch (err) {
      setError(err.response?.data?.detail || 'Quick AI Shield check failed.')
    } finally {
      setScanning(false)
    }
  }

  const handleTargetToolChange = async (tool) => {
    setTargetTool(tool)
    if (report?.findings?.length) {
      try {
        const res = await api.post('/ai-shield/fix-prompt', {
          project_name: report.project_name || 'My AI Web App',
          target_tool: tool,
          findings: report.findings.slice(0, 50).map((f) => ({
            rule_id: f.rule_id,
            severity: f.severity,
            title: f.title,
            file_path: f.file_path,
            line_number: f.line_number || 1,
            evidence: f.evidence || '',
            recommendation: f.recommendation || f.suggested_pqc || '',
          })),
        })
        if (res.data?.prompt) {
          setMasterPromptOverride(res.data.prompt)
        }
      } catch {
        setMasterPromptOverride(buildFallbackPrompt(report.project_name || 'My AI Web App', tool, report.findings))
      }
    }
  }

  const handleCopyFindingPrompt = async (finding) => {
    await fetchAndCopyAiFixPrompt({
      projectName: report?.project_name || sandboxName || 'My AI Web App',
      targetTool,
      findings: [finding],
    })
    markCopied(finding.fingerprint)
  }

  const updateCurrentFileContent = (val) => {
    setSandboxFiles((prev) =>
      prev.map((item, idx) => (idx === activeFileIdx ? { ...item, content: val } : item)),
    )
  }

  const updateCurrentFilePath = (val) => {
    setSandboxFiles((prev) =>
      prev.map((item, idx) => (idx === activeFileIdx ? { ...item, path: val } : item)),
    )
  }

  const checklist = report?.ship_it_checklist
  const allFindings = report?.findings || []
  const secretAndBaasCount = allFindings.filter(
    (f) => f.category === 'secret_exposure' || f.category === 'baas_security',
  ).length

  const filteredFindings = allFindings.filter((f) => {
    if (categoryFilter === 'all') return true
    if (categoryFilter === 'secrets') return f.category === 'secret_exposure'
    if (categoryFilter === 'auth') {
      return ['authentication', 'api_security', 'session_security', 'injection_risk'].includes(f.category)
    }
    if (categoryFilter === 'baas') return f.category === 'baas_security'
    if (categoryFilter === 'deps') return f.category === 'ai_dependencies'
    return !String(f.rule_id || '').startsWith('AIDEV')
  })

  const currentFile = sandboxFiles[activeFileIdx] || sandboxFiles[0]
  const displayedMasterPrompt = masterPromptOverride || report?.master_ai_fix_prompt || ''

  return (
    <>
      <section className="page-heading">
        <div>
          <div className="eyebrow">AI-ASSISTED WEB DEV GUARDRAILS · 6-TOOL SUITE</div>
          <h1>AI Dev Shield</h1>
          <p>
            Built for developers shipping with Cursor, Claude, ChatGPT, Bolt, Lovable, or Antigravity — catch leaked{' '}
            <code>VITE_</code>/<code>NEXT_PUBLIC_</code> secrets, vibe-coded JWT/CORS flaws, missing Supabase RLS, and
            hallucinated packages before deploy.
          </p>
        </div>

        <div className="action-bar">
          <div className="segmented-tabs">
            <button
              type="button"
              className={`seg-tab ${explainMode === 'beginner' ? 'active' : ''}`}
              onClick={() => setExplainMode('beginner')}
            >
              Beginner Explain
            </button>
            <button
              type="button"
              className={`seg-tab ${explainMode === 'pro' ? 'active' : ''}`}
              onClick={() => setExplainMode('pro')}
            >
              Pro Technical
            </button>
          </div>

          <select
            className="qs-select qs-select-inline"
            value={selectedProjectId || ''}
            onChange={(e) => setSelectedProjectId(Number(e.target.value))}
          >
            {projects.length === 0 && <option value="">No saved projects</option>}
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                #{p.id} — {p.name}
              </option>
            ))}
          </select>

          <button
            type="button"
            className="primary-button"
            onClick={runProjectScan}
            disabled={scanning || !selectedProjectId}
          >
            <ShieldCheck size={16} />
            {scanning ? 'Scanning...' : 'Scan Saved Project'}
          </button>
        </div>
      </section>

      {error && (
        <div className="alert-banner alert-error">
          <ShieldAlert size={18} />
          <span>{error}</span>
        </div>
      )}

      <section className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header" style={{ flexWrap: 'wrap' }}>
          <div>
            <h2 className="panel-title">Instant AI Code & Config Sandbox (No Repo Required)</h2>
            <p className="panel-subtitle">
              Paste your AI-generated <code>.env</code>, backend auth route, Supabase SQL / Firebase rules, and{' '}
              <code>package.json</code> to run all 6 checks immediately.
            </p>
          </div>
          <div className="action-bar">
            <button
              type="button"
              className="secondary-button"
              onClick={() => {
                setSandboxFiles(VULNERABLE_SAMPLE_FILES)
                setActiveFileIdx(0)
              }}
            >
              Load Vulnerable AI Sample
            </button>
            <button
              type="button"
              className="secondary-button"
              onClick={() => {
                setSandboxFiles(CLEAN_SAMPLE_FILES)
                setActiveFileIdx(0)
              }}
            >
              Load Clean Sample
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 1fr)', gap: 14, marginBottom: 12 }}>
          <label className="qs-label" style={{ marginTop: 0 }}>
            App / Project Name
            <input
              className="qs-field"
              type="text"
              value={sandboxName}
              onChange={(e) => setSandboxName(e.target.value)}
              placeholder="My AI SaaS"
            />
          </label>
          <label className="qs-label" style={{ marginTop: 0 }}>
            Target AI Assistant (for 1-Click Fix Prompts)
            <select
              className="qs-select"
              value={targetTool}
              onChange={(e) => void handleTargetToolChange(e.target.value)}
            >
              {AI_TOOLS.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 10 }}>
          <div className="segmented-tabs">
            {sandboxFiles.map((f, idx) => (
              <button
                key={`${idx}-${f.path}`}
                type="button"
                className={`seg-tab ${activeFileIdx === idx ? 'active' : ''}`}
                onClick={() => setActiveFileIdx(idx)}
              >
                <FileCode2 size={13} />
                {f.path}
              </button>
            ))}
          </div>

          <input
            className="qs-field"
            style={{ width: 250, marginTop: 0, padding: '7px 11px', fontSize: 12.5, fontFamily: 'var(--font-mono)' }}
            type="text"
            value={currentFile?.path || ''}
            onChange={(e) => updateCurrentFilePath(e.target.value)}
            aria-label="Current file path"
          />
        </div>

        <textarea
          className="qs-textarea"
          rows={8}
          value={currentFile?.content || ''}
          onChange={(e) => updateCurrentFileContent(e.target.value)}
        />

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 14, marginTop: 14 }}>
          <label className="qs-checkbox-label">
            <input
              type="checkbox"
              checked={verifyRegistry}
              onChange={(e) => setVerifyRegistry(e.target.checked)}
            />
            Verify package names live against npm & PyPI registries (catches hallucinated 404 packages)
          </label>

          <button
            type="button"
            className="primary-button"
            onClick={runQuickSandboxScan}
            disabled={scanning}
          >
            <Wand2 size={16} />
            {scanning ? 'Auditing AI Code...' : 'Run Instant AI Shield Check'}
          </button>
        </div>
      </section>

      {report && checklist && (
        <>
          <section className="metrics-grid" style={{ marginBottom: 18 }}>
            <div
              className="metric-card"
              style={{ '--card-accent': checklist.launch_ready ? 'var(--green)' : 'var(--red)' }}
            >
              <div className="metric-top">
                <span className="metric-label">Ship-It Verdict</span>
                <span
                  className="metric-icon"
                  style={{ color: checklist.launch_ready ? 'var(--green)' : 'var(--red)' }}
                >
                  <Rocket size={18} />
                </span>
              </div>
              <div
                className="metric-value"
                style={{
                  fontSize: 22,
                  color: checklist.launch_ready ? 'var(--green)' : 'var(--red)',
                }}
              >
                {checklist.launch_ready ? 'READY TO SHIP' : 'FIX BLOCKERS'}
              </div>
              <p className="metric-note">
                {checklist.passed_checks} / {checklist.total_checks} pre-deploy checks passed
              </p>
            </div>

            <div className="metric-card" style={{ '--card-accent': 'var(--cyan)' }}>
              <div className="metric-top">
                <span className="metric-label">Launch Readiness</span>
                <span className="metric-icon" style={{ color: 'var(--cyan)' }}>
                  <CheckCircle2 size={18} />
                </span>
              </div>
              <div className="metric-value" style={{ color: 'var(--cyan)' }}>
                {checklist.readiness_percent}%
              </div>
              <p className="metric-note">10-point AI web app launch gate</p>
            </div>

            <div className="metric-card" style={{ '--card-accent': 'var(--yellow)' }}>
              <div className="metric-top">
                <span className="metric-label">Total Issues Found</span>
                <span
                  className="metric-icon"
                  style={{ color: 'var(--yellow)', background: 'rgba(251, 191, 36, 0.12)' }}
                >
                  <Bot size={18} />
                </span>
              </div>
              <div className="metric-value">{report.total_combined_findings}</div>
              <p className="metric-note">
                {report.ai_shield_findings_count} AI-dev +{' '}
                {Math.max(0, report.total_combined_findings - report.ai_shield_findings_count)} crypto/web
              </p>
            </div>

            <div className="metric-card" style={{ '--card-accent': 'var(--purple)' }}>
              <div className="metric-top">
                <span className="metric-label">Secret & BaaS Leaks</span>
                <span
                  className="metric-icon"
                  style={{ color: 'var(--purple)', background: 'rgba(167, 139, 250, 0.12)' }}
                >
                  <KeyRound size={18} />
                </span>
              </div>
              <div className="metric-value">{secretAndBaasCount}</div>
              <p className="metric-note">Env keys & Supabase / Firebase rules</p>
            </div>
          </section>

          <section className="panel" style={{ marginBottom: 20 }}>
            <div className="panel-header" style={{ flexWrap: 'wrap' }}>
              <div>
                <h2 className="panel-title">AI Dev Shield Report — {report.project_name}</h2>
                <p className="panel-subtitle">
                  Mode: {explainMode === 'beginner' ? 'Beginner Plain-English Coach' : 'Pro Technical Details'} ·
                  Prompt Target: {targetTool}
                </p>
              </div>
              <div className="action-bar">
                <button
                  type="button"
                  className="secondary-button"
                  onClick={() => copyRawText('master-top', displayedMasterPrompt)}
                >
                  <Copy size={14} />
                  {copiedKey === 'master-top' ? 'Copied Master Prompt!' : 'Copy All Fixes for AI'}
                </button>
              </div>
            </div>

            <div className="segmented-tabs" style={{ marginBottom: 18 }}>
              {[
                ['findings', `Findings & Coach (${allFindings.length})`],
                ['checklist', `10-Point Ship-It Gate (${checklist.passed_checks}/${checklist.total_checks})`],
                ['prompt', 'Master "Fix-With-AI" Prompt'],
                ['dotenv', 'Safe .env.example Generator'],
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
              <>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 14 }}>
                  {[
                    ['all', 'All Issues'],
                    ['secrets', 'Env & Secret Leaks'],
                    ['auth', 'Vibe-Code Auth / JWT / CORS'],
                    ['baas', 'Supabase & Firebase'],
                    ['deps', 'AI Packages & Slopsquatting'],
                    ['crypto', 'Crypto & Web Posture'],
                  ].map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      className={categoryFilter === id ? 'primary-button' : 'secondary-button'}
                      style={{ padding: '6px 12px', fontSize: 12 }}
                      onClick={() => setCategoryFilter(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {filteredFindings.length === 0 ? (
                  <div className="empty-state">
                    No issues in this category — your code passed these guardrails!
                  </div>
                ) : (
                  <div className="activity-list">
                    {filteredFindings.map((f) => (
                      <div
                        className="activity-row"
                        key={f.fingerprint}
                        style={{ alignItems: 'flex-start', flexWrap: 'wrap' }}
                      >
                        <div className="activity-main">
                          <div
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              gap: 8,
                              flexWrap: 'wrap',
                              marginBottom: 4,
                            }}
                          >
                            <span className={`tag ${severityTagClass(f.severity)}`}>
                              {(f.severity || 'high').toUpperCase()}
                            </span>
                            <strong>
                              {f.rule_id} · {f.title}
                            </strong>
                            <span className="tag tag-purple">{f.algorithm}</span>
                          </div>

                          <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                            {f.file_path}:{f.line_number} · category: {f.category}
                          </span>
                          <code className="evidence-chip">{f.evidence}</code>

                          {explainMode === 'beginner' && f.plain_english ? (
                            <PlainEnglishCoachBox plainEnglish={f.plain_english} />
                          ) : (
                            <>
                              <span style={{ marginTop: 6 }}>{f.explanation}</span>
                              <span style={{ marginTop: 4, color: 'var(--green)' }}>
                                Fix: {f.recommendation}
                              </span>
                              <span style={{ marginTop: 2 }}>Guardrail / PQC: {f.suggested_pqc}</span>
                            </>
                          )}
                        </div>

                        <button
                          type="button"
                          className="secondary-button"
                          onClick={() => void handleCopyFindingPrompt(f)}
                        >
                          <Sparkles size={13} />
                          {copiedKey === f.fingerprint ? 'Copied Prompt!' : 'Copy AI Fix Prompt'}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}

            {activeTab === 'checklist' && (
              <div>
                <div style={{ marginBottom: 16 }}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: 12.5,
                      marginBottom: 6,
                    }}
                  >
                    <strong>Pre-Deploy Launch Readiness ({checklist.verdict})</strong>
                    <span style={{ color: 'var(--cyan)', fontFamily: 'var(--font-mono)' }}>
                      {checklist.readiness_percent}%
                    </span>
                  </div>
                  <div className="progress-track" style={{ height: 10 }}>
                    <div
                      className="progress-fill"
                      style={{
                        width: `${checklist.readiness_percent}%`,
                        background: checklist.launch_ready ? 'var(--green)' : 'var(--yellow)',
                      }}
                    />
                  </div>
                </div>

                <div className="activity-list">
                  {(checklist.items || []).map((item) => (
                    <div className="activity-row" key={item.id}>
                      <div className="activity-main">
                        <strong>{item.label}</strong>
                        <span>
                          {item.status === 'pass'
                            ? 'Passed — no blocking issues triggered.'
                            : `Triggered: ${item.triggered_rules.join(', ')} · How to pass: ${item.how_to_pass}`}
                        </span>
                      </div>
                      <span
                        className={`tag ${
                          item.status === 'pass'
                            ? 'tag-green'
                            : item.status === 'warn'
                              ? 'tag-yellow'
                              : 'tag-red'
                        }`}
                      >
                        {item.status.toUpperCase()}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {activeTab === 'prompt' && (
              <div>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: 10,
                    marginBottom: 12,
                  }}
                >
                  <div className="segmented-tabs">
                    {AI_TOOLS.map((tool) => (
                      <button
                        key={tool}
                        type="button"
                        className={`seg-tab ${targetTool === tool ? 'active' : ''}`}
                        onClick={() => void handleTargetToolChange(tool)}
                      >
                        <Bot size={13} />
                        {tool}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    className="primary-button"
                    onClick={() => copyRawText('master-prompt', displayedMasterPrompt)}
                  >
                    <Copy size={14} />
                    {copiedKey === 'master-prompt' ? 'Copied to Clipboard!' : `Copy Prompt for ${targetTool}`}
                  </button>
                </div>

                <div className="code-window">
                  <div className="code-window-bar">
                    <span className="code-dots">
                      <i />
                      <i />
                      <i />
                    </span>
                    <span>fix_with_ai_prompt.md ({targetTool})</span>
                  </div>
                  <pre className="code-pre" style={{ color: '#a7f3d0', whiteSpace: 'pre-wrap' }}>
                    {displayedMasterPrompt}
                  </pre>
                </div>
              </div>
            )}

            {activeTab === 'dotenv' && (
              <div className="content-grid-equal">
                <div>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      marginBottom: 10,
                    }}
                  >
                    <strong style={{ fontSize: 13.5 }}>Sanitized .env.example</strong>
                    <button
                      type="button"
                      className="secondary-button"
                      onClick={() => copyRawText('env-example', report.safe_env_example || '')}
                    >
                      <Copy size={13} />
                      {copiedKey === 'env-example' ? 'Copied!' : 'Copy .env.example'}
                    </button>
                  </div>
                  <p className="panel-subtitle" style={{ marginBottom: 10 }}>
                    Dangerous <code>VITE_</code> / <code>NEXT_PUBLIC_</code> / <code>REACT_APP_</code> prefixes and
                    secret values are stripped automatically so you can commit this template safely.
                  </p>
                  <div className="code-window">
                    <div className="code-window-bar">
                      <span className="code-dots">
                        <i />
                        <i />
                        <i />
                      </span>
                      <span>.env.example</span>
                    </div>
                    <pre className="code-pre" style={{ color: '#6ee7b7' }}>
                      {report.safe_env_example}
                    </pre>
                  </div>
                </div>

                <div>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      marginBottom: 10,
                    }}
                  >
                    <strong style={{ fontSize: 13.5 }}>Recommended .gitignore Rules</strong>
                    <span className="tag tag-cyan">
                      <PackageCheck size={12} /> GIT HYGIENE
                    </span>
                  </div>
                  <p className="panel-subtitle" style={{ marginBottom: 10 }}>
                    Add these lines to your root <code>.gitignore</code> so secret files are never pushed to GitHub.
                  </p>
                  <div className="code-window">
                    <div className="code-window-bar">
                      <span className="code-dots">
                        <i />
                        <i />
                        <i />
                      </span>
                      <span>.gitignore</span>
                    </div>
                    <pre className="code-pre">
                      {['# Environment variables (keep secrets out of Git)', '.env', '.env.*', '!.env.example'].join(
                        '\n',
                      )}
                    </pre>
                  </div>
                </div>
              </div>
            )}
          </section>
        </>
      )}

      <footer className="footer">
        QUANTUM SHIELD · AI WEB DEV SHIELD & PRE-DEPLOY LAUNCH GATE
      </footer>
    </>
  )
}
