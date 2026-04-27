import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowRight,
  Bot,
  RefreshCw,
  ChevronDown,
  ChevronRight,
  Copy,
  FileCode2,
  FolderOpen,
  FolderTree,
  Gauge,
  Play,
  ScrollText,
  Shield,
  SquareTerminal,
  Upload,
} from 'lucide-react'

const reportTemplate = {
  timestamp: '',
  source: '',
  scanned_files: 0,
  total_findings: 0,
  findings: [],
}

const pipelineSteps = [
  'File Explorer',
  'Code Analyzer',
  'Math Scorer',
  'Debate Round',
  'Istio Policy Generator',
]

const severityStyle = {
  CRITICAL: 'bg-sev-critical/20 text-sev-critical',
  HIGH: 'bg-sev-high/20 text-sev-high',
  MEDIUM: 'bg-sev-medium/20 text-sev-medium',
  LOW: 'bg-sev-low/20 text-sev-low',
}

const verdictStyle = {
  CONFIRMED: 'bg-gradient-to-r from-aegis-purple to-aegis-cyan text-aegis-text',
  FALSE_POSITIVE: 'bg-aegis-muted/20 text-aegis-muted',
  NEEDS_HUMAN_REVIEW: 'bg-aegis-cyan/20 text-aegis-cyan',
}

function nextFeedId() {
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`
}

function derivePipelineStepIndex(logs) {
  let idx = 0
  for (const line of logs) {
    if (line.includes('=== SentinelAgents Pipeline ===') || line.includes('Source:')) {
      idx = Math.max(idx, 0)
    }
    if (line.includes('Found ') && line.includes('file')) {
      idx = Math.max(idx, 0)
    }
    if (line.includes('[Stage 1]')) idx = 1
    if (line.includes('[Stage 2]')) idx = 2
    if (line.includes('[Stage 3]') || line.includes('[DEBATE]')) idx = 3
    if (line.includes('[Stage 4]')) idx = 3
    if (line.includes('[Stage 5]')) idx = 4
    if (line.includes('=== Pipeline Complete ===')) idx = 4
  }
  return Math.min(idx, 4)
}

// ── Debate-feed parser ────────────────────────────────────────────────────────
// Rules:
//  • Skip bare `{` / `}` lines or lines starting with ```json  (stray JSON artifacts)
//  • PROSECUTOR / DEFENDER text is JSON-unwrapped: {"argument":"..."} → inner string
//  • Confidence: lines are appended to the previous speaker bubble
//  • Judge lines accumulate into ONE judge bubble; a second Verdict: block that
//    looks like "Verdict: CONFIRMED (ratio: X)" (the dedup repeat) is ignored
//  • [Round N] markers inject a round-divider entry

/** If raw text is a JSON object with an `argument` or `text` key, return that value. */
function extractArgText(raw) {
  const s = raw.trim()
  if (s.startsWith('{') && s.endsWith('}')) {
    try {
      const obj = JSON.parse(s)
      return (typeof obj.argument === 'string' ? obj.argument : obj.text ?? s).trim()
    } catch {
      return s // partial / invalid JSON — show as-is
    }
  }
  return s
}

function appendDebateFeed(prev, line) {
  const trimmed = line.trim()

  // 1. Skip noise
  if (trimmed === '{' || trimmed === '}' || trimmed.startsWith('```')) return prev

  // 2. Round header  [Round 0], [Round 1], …
  const mRound = trimmed.match(/^\[Round\s*(\d+)\]/i)
  if (mRound) {
    return [
      ...prev,
      { id: nextFeedId(), role: 'round', round: Number(mRound[1]) },
    ].slice(-200)
  }

  // 3. PROSECUTOR
  const mPro = trimmed.match(/^PROSECUTOR:\s*(.+)$/)
  if (mPro) {
    const text = extractArgText(mPro[1].trim())
    if (!text || text === '{') return prev
    return [...prev, { id: nextFeedId(), role: 'prosecutor', text }].slice(-200)
  }

  // 4. DEFENDER
  const mDef = trimmed.match(/^DEFENDER:\s*(.+)$/)
  if (mDef) {
    const text = extractArgText(mDef[1].trim())
    if (!text || text === '{') return prev
    return [...prev, { id: nextFeedId(), role: 'defender', text }].slice(-200)
  }

  // 5. Confidence: — attach to previous speaker bubble
  const mConf = trimmed.match(/^Confidence:\s*.+$/)
  if (mConf && prev.length > 0) {
    const last = prev[prev.length - 1]
    if (last.role === 'prosecutor' || last.role === 'defender') {
      return [...prev.slice(0, -1), { ...last, confidence: trimmed.replace(/^Confidence:\s*/, '') }].slice(-200)
    }
  }

  // 6. Judge lines
  const isVerdictLine = /^Verdict:/.test(trimmed)
  const isJudgeLine =
    isVerdictLine ||
    /^Ratio:/.test(trimmed) ||
    /^Explanation:/.test(trimmed) ||
    trimmed.includes('[Judge]')

  if (isJudgeLine) {
    // Dedup: the second short "Verdict: CONFIRMED (ratio: X)" repeat — skip it
    const existingJudge = prev.find((e) => e.role === 'judge')
    if (existingJudge && isVerdictLine && trimmed.includes('(ratio:') && trimmed.split(' ').length < 8) {
      return prev
    }

    if (prev.length > 0 && prev[prev.length - 1].role === 'judge') {
      const last = prev[prev.length - 1]
      return [...prev.slice(0, -1), { ...last, text: `${last.text}\n${trimmed}` }].slice(-200)
    }
    return [...prev, { id: nextFeedId(), role: 'judge', text: trimmed }].slice(-200)
  }

  return prev
}

// ── Debate bubble: formatted, collapsible argument text ───────────────────────
const BUBBLE_LIMIT = 320

function ArgText({ text }) {
  const [expanded, setExpanded] = useState(false)
  const needsClamp = text.length > BUBBLE_LIMIT
  const display = needsClamp && !expanded ? text.slice(0, BUBBLE_LIMIT) + '\u2026' : text

  // Render **bold** spans and preserve numbered list items as block rows
  function renderLine(str, key) {
    const parts = str.split(/(\*\*[^*]+\*\*)/g)
    return (
      <span key={key}>
        {parts.map((p, i) =>
          p.startsWith('**') && p.endsWith('**') ? (
            <strong key={i} className="font-semibold text-aegis-text">{p.slice(2, -2)}</strong>
          ) : (
            p
          )
        )}
      </span>
    )
  }

  const lines = display.split('\n')
  return (
    <div className="text-left">
      <div className="space-y-1 leading-relaxed">
        {lines.map((ln, i) => {
          const numberedMatch = ln.match(/^(\d+)\)\s+(.*)$/)
          if (numberedMatch) {
            return (
              <div key={i} className="flex gap-2">
                <span className="shrink-0 font-semibold opacity-60">{numberedMatch[1]}.</span>
                <span>{renderLine(numberedMatch[2], i)}</span>
              </div>
            )
          }
          return <div key={i}>{renderLine(ln, i)}</div>
        })}
      </div>
      {needsClamp && (
        <button
          type="button"
          onClick={() => setExpanded((p) => !p)}
          className="mt-2 text-[11px] opacity-50 transition hover:opacity-90"
        >
          {expanded ? '\u2191 Show less' : '\u2193 Read more'}
        </button>
      )}
    </div>
  )
}

async function consumeScanStream(response, onEvent) {
  if (!response.body) {
    throw new Error('No response body')
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    buffer += decoder.decode(value, { stream: true })
    const parts = buffer.split('\n\n')
    buffer = parts.pop() ?? ''
    for (const part of parts) {
      for (const row of part.split('\n')) {
        if (!row.startsWith('data: ')) continue
        const payload = JSON.parse(row.slice(6))
        onEvent(payload)
      }
    }
  }
  if (buffer.trim()) {
    for (const part of buffer.split('\n\n')) {
      for (const row of part.split('\n')) {
        if (!row.startsWith('data: ')) continue
        const payload = JSON.parse(row.slice(6))
        onEvent(payload)
      }
    }
  }
}

function TopNav({ view, setView }) {
  return (
    <header className="sticky top-0 z-40 border-b border-aegis-border bg-aegis-bg/90 backdrop-blur-md">
      <nav className="mx-auto flex max-w-[1400px] items-center justify-between px-6 py-3">
        <div className="flex items-center gap-3">
          <img src="/AegisQuant_logo_black_bg.png" alt="Aegis Quant logo" className="h-10 w-auto rounded" />
          <div className="leading-tight">
            <p className="text-base font-semibold text-aegis-text">
              <span>Aegis</span>{' '}
              <span className="bg-gradient-to-r from-aegis-purple to-aegis-cyan bg-clip-text text-transparent">
                Quant
              </span>
            </p>
            <p className="text-[10px] uppercase tracking-[0.18em] text-aegis-muted">
              Guarding Truth. Measuring What Matters.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {['scan', 'pipeline', 'results'].map((item) => (
            <button
              key={item}
              type="button"
              onClick={() => setView(item)}
              className={`rounded-full border px-4 py-2 text-sm capitalize transition-all duration-200 ${
                view === item
                  ? 'border-aegis-cyan bg-aegis-cyan/20 text-aegis-cyan'
                  : 'border-aegis-border text-aegis-muted hover:text-aegis-text'
              }`}
            >
              {item}
            </button>
          ))}
        </div>
      </nav>
    </header>
  )
}

// ── File / Folder import button (used when sourceType === 'Local File') ──────
function LocalImportButton({ onSelect }) {
  const fileRef = useRef(null)
  const folderRef = useRef(null)

  const handleFiles = (fileList) => {
    if (!fileList || fileList.length === 0) return
    // Prefer the webkitRelativePath (folder pick) or fall back to single file name
    const first = fileList[0]
    const rootPath = first.webkitRelativePath
      ? first.webkitRelativePath.split('/')[0]
      : first.name
    onSelect(rootPath)
  }

  return (
    <div className="flex w-full flex-col items-center justify-center gap-4 rounded-2xl border-2 border-dashed border-aegis-border bg-aegis-surface/40 px-6 py-8 transition-colors duration-200 hover:border-aegis-cyan/50">
      <div className="flex items-center gap-2 text-aegis-muted">
        <Upload size={20} className="text-aegis-cyan" />
        <span className="text-sm">Import a file or folder to scan</span>
      </div>

      <div className="flex gap-3">
        {/* Single file */}
        <button
          type="button"
          onClick={() => fileRef.current?.click()}
          className="inline-flex items-center gap-2 rounded-xl border border-aegis-border bg-aegis-surface px-5 py-2.5 text-sm text-aegis-text transition-all duration-200 hover:border-aegis-cyan hover:text-aegis-cyan"
        >
          <FileCode2 size={16} />
          Import File
        </button>
        <input
          ref={fileRef}
          type="file"
          accept=".py"
          className="hidden"
          onChange={(e) => handleFiles(e.target.files)}
        />

        {/* Folder */}
        <button
          type="button"
          onClick={() => folderRef.current?.click()}
          className="inline-flex items-center gap-2 rounded-xl border border-aegis-purple bg-aegis-purple/10 px-5 py-2.5 text-sm text-aegis-purple transition-all duration-200 hover:bg-aegis-purple/20"
        >
          <FolderOpen size={16} />
          Import Folder
        </button>
        {/* webkitdirectory lets users pick an entire folder */}
        <input
          ref={folderRef}
          type="file"
          // @ts-ignore — non-standard but widely supported
          webkitdirectory="true"
          multiple
          className="hidden"
          onChange={(e) => handleFiles(e.target.files)}
        />
      </div>

      <p className="text-xs text-aegis-muted">
        The extracted path will be sent to the backend pipeline.
      </p>
    </div>
  )
}

function ScanPage({ sourceType, setSourceType, sourceValue, setSourceValue, onRun, loadingScan }) {
  return (
    <section className="relative flex min-h-[calc(100vh-72px)] items-center justify-center overflow-hidden px-6">
      {/* grid background */}
      <div className="pointer-events-none absolute inset-0 opacity-20 [background-image:linear-gradient(#1E2A45_1px,transparent_1px),linear-gradient(to_right,#1E2A45_1px,transparent_1px)] [background-size:48px_48px]" />
      <div className="absolute left-[8%] top-[20%] text-aegis-cyan/10">
        <Shield size={180} />
      </div>
      <div className="absolute bottom-[18%] right-[10%] text-aegis-purple/10">
        <Shield size={130} />
      </div>

      <div className="glass-card relative z-10 w-full max-w-4xl rounded-3xl p-10 text-center">
        <img
          src="/AegisQuant_logo_black_bg.png"
          alt="Aegis Quant logo"
          className="mx-auto mb-6 h-30 w-auto rounded-xl"
        />
        <h1 className="text-5xl font-bold leading-tight">
          <span className="bg-gradient-to-r from-aegis-purple to-aegis-cyan bg-clip-text text-transparent">
            Guarding Truth. Measuring What Matters.
          </span>
        </h1>
        <p className="mx-auto mt-4 max-w-3xl text-lg text-aegis-muted">
          Paste a GitHub repo URL or import a local file / folder to begin AI-powered vulnerability
          analysis.
        </p>

        {/* source type toggle */}
        <div className="mx-auto mt-8 inline-flex rounded-full border border-aegis-border bg-aegis-surface p-1">
          {['GitHub Repo', 'Local File'].map((type) => (
            <button
              key={type}
              type="button"
              onClick={() => {
                setSourceType(type)
                setSourceValue('') // clear value when switching modes
              }}
              className={`rounded-full px-6 py-2 text-sm font-medium transition-all duration-200 ${
                sourceType === type
                  ? 'bg-gradient-to-r from-aegis-purple to-aegis-cyan text-aegis-text'
                  : 'text-aegis-muted'
              }`}
            >
              {type}
            </button>
          ))}
        </div>

        {/* input area */}
        <div className="mx-auto mt-6 max-w-3xl">
          {sourceType === 'GitHub Repo' ? (
            /* ── GitHub: plain text input + Run button side-by-side ── */
            <div className="flex gap-3">
              <input
                value={sourceValue}
                onChange={(e) => setSourceValue(e.target.value)}
                className="w-full rounded-xl border border-aegis-border bg-aegis-surface px-5 py-3 text-aegis-text outline-none ring-aegis-cyan placeholder:text-aegis-muted/50 focus:ring-2"
                placeholder="https://github.com/org/repo"
              />
              <button
                type="button"
                onClick={onRun}
                disabled={loadingScan || !sourceValue.trim()}
                className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-aegis-purple to-aegis-cyan px-6 py-3 font-semibold text-aegis-text shadow-[0_0_24px_rgba(0,212,255,0.35)] transition-all duration-200 hover:shadow-[0_0_30px_rgba(0,212,255,0.5)] disabled:opacity-40"
              >
                <Play size={18} /> {loadingScan ? 'Running…' : 'Run Scan'}
              </button>
            </div>
          ) : (
            /* ── Local File: import button then selected path preview ── */
            <div className="space-y-4">
              <LocalImportButton onSelect={setSourceValue} />

              {sourceValue && (
                <div className="flex items-center justify-between rounded-xl border border-aegis-border bg-aegis-surface px-4 py-3 text-left text-sm">
                  <span className="flex items-center gap-2 text-aegis-text">
                    <FileCode2 size={15} className="shrink-0 text-aegis-cyan" />
                    <span className="truncate font-mono">{sourceValue}</span>
                  </span>
                  <button
                    type="button"
                    onClick={() => setSourceValue('')}
                    className="ml-3 shrink-0 text-xs text-aegis-muted hover:text-sev-critical"
                  >
                    ✕ Clear
                  </button>
                </div>
              )}

              <button
                type="button"
                onClick={onRun}
                disabled={loadingScan || !sourceValue.trim()}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-aegis-purple to-aegis-cyan py-3 font-semibold text-aegis-text shadow-[0_0_24px_rgba(0,212,255,0.35)] transition-all duration-200 hover:shadow-[0_0_30px_rgba(0,212,255,0.5)] disabled:opacity-40"
              >
                <Play size={18} /> {loadingScan ? 'Running…' : 'Run Scan'}
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  )
}

function toTitleFromCwe(cweName, cweId) {
  if (cweName && cweName.trim()) return cweName
  const fallback = {
    'CWE-89': 'SQL Injection',
    'CWE-502': 'Unsafe Deserialization',
    'CWE-798': 'Hardcoded Credentials',
    'CWE-259': 'Hardcoded Credentials',
    'CWE-312': 'Cleartext Storage',
  }
  return fallback[cweId] ?? 'Security Finding'
}

function extractDebateSummary(transcript = [], verdict = {}) {
  const firstRound = transcript[0] ?? {}
  return {
    prosecutor: firstRound?.prosecutor?.argument ?? 'No prosecutor argument available.',
    defender: firstRound?.defender?.argument ?? 'No defender argument available.',
    judge:
      verdict?.explanation ||
      `Ratio ${verdict?.verdict_ratio ?? '-'} - ${verdict?.verdict ?? 'NEEDS_REVIEW'}.`,
  }
}

function mapReportFinding(item, index) {
  const transcript = item?.pipeline_state?.debate?.transcript ?? []
  const verdictObj = item?.pipeline_state?.debate?.verdict ?? {}
  const summary = extractDebateSummary(transcript, verdictObj)
  const codeSnippet =
    item?.pipeline_state?.code_analyzer?.ast_analysis?.function_body ||
    item?.code_snippet ||
    'Snippet unavailable for this finding.'
  const policy =
    item?.pipeline_state?.network_policy || '# No generated Istio policy for this finding.'
  return {
    id: index + 1,
    file: item?.file ?? `finding_${index + 1}`,
    cwe: item?.vulnerability?.cwe_id ?? 'CWE-UNKNOWN',
    title: toTitleFromCwe(item?.vulnerability?.cwe_name, item?.vulnerability?.cwe_id),
    severity: item?.severity ?? 'LOW',
    frs: Number(item?.risk_score ?? 0),
    verdict: item?.verdict ?? verdictObj?.verdict ?? 'NEEDS_REVIEW',
    prosecutor: summary.prosecutor,
    defender: summary.defender,
    judge: summary.judge,
    policy,
    snippet: codeSnippet,
  }
}

function PipelinePage({
  findings,
  report,
  sourceValue,
  refreshReport,
  loadingReport,
  scanLogs,
  debateFeed,
  loadingScan,
}) {
  const leadFinding = findings[0]
  const sourceMatchesExecution = Boolean(report?.source) && report.source === sourceValue
  const hasExecution = Boolean(report?.timestamp)
  const pipelineComplete = scanLogs.some((line) => line.includes('=== Pipeline Complete ==='))
  const activeStepIndex = useMemo(() => derivePipelineStepIndex(scanLogs), [scanLogs])

  const logs =
    scanLogs.length > 0
      ? scanLogs
      : [
          `[Input] ${sourceValue || 'No source provided'}`,
          `[Last Execution Source] ${report?.source || 'No execution found'}`,
          `[Execution Timestamp] ${report?.timestamp || 'N/A'}`,
          `[Scanned Files] ${report?.scanned_files ?? 0}`,
          `[Findings] ${findings.length}`,
        ]

  return (
    <section className="mx-auto grid min-h-[calc(100vh-72px)] w-full max-w-[1400px] grid-cols-12 gap-6 px-6 py-8">
      <div className="glass-card col-span-5 rounded-2xl p-6">
        <div className="mb-5 flex items-center justify-between">
          <h2 className="text-xl font-semibold text-aegis-text">Live Pipeline</h2>
          <button
            type="button"
            onClick={refreshReport}
            className="inline-flex items-center gap-1 rounded-lg border border-aegis-border px-3 py-1 text-xs text-aegis-cyan"
          >
            <RefreshCw size={12} className={loadingReport ? 'animate-spin' : ''} />
            Refresh report
          </button>
        </div>

        <ol className="space-y-4">
          {pipelineSteps.map((step, index) => {
            let status = 'PENDING'
            if (pipelineComplete) {
              status = 'DONE'
            } else if (!loadingScan && hasExecution && scanLogs.length === 0) {
              status = 'DONE'
            } else if (loadingScan) {
              if (index < activeStepIndex) status = 'DONE'
              else if (index === activeStepIndex) status = 'RUNNING'
              else status = 'PENDING'
            } else if (scanLogs.length > 0) {
              if (index < activeStepIndex) status = 'DONE'
              else if (index === activeStepIndex) status = 'RUNNING'
              else status = 'PENDING'
            }
            return (
              <li key={step} className="flex gap-3">
                <div
                  className={`mt-0.5 grid h-8 w-8 place-content-center rounded-full border text-xs font-semibold ${
                    status === 'RUNNING'
                      ? 'owl-glow border-aegis-cyan bg-aegis-cyan/20 text-aegis-cyan'
                      : status === 'DONE'
                        ? 'border-aegis-purple bg-aegis-purple/20 text-aegis-purple'
                        : 'border-aegis-border text-aegis-muted'
                  }`}
                >
                  {index + 1}
                </div>
                <div className="flex-1 rounded-xl border border-aegis-border bg-aegis-surface/60 p-3">
                  <p className="font-medium text-aegis-text">{step}</p>
                  <p className="text-xs text-aegis-muted">{status}</p>
                </div>
              </li>
            )
          })}
        </ol>
      </div>

      <div className="glass-card col-span-7 rounded-2xl p-6">
        <h2 className="mb-2 text-xl font-semibold text-aegis-text">Agent debate (live)</h2>
        <p className="mb-4 text-xs text-aegis-muted">
          Parsed from pipeline stdout as the scan runs. Full structured transcript is in the results
          report after completion.
        </p>

        {debateFeed.length === 0 && !loadingScan && !leadFinding ? (
          <div className="rounded-xl border border-aegis-border bg-aegis-surface/50 p-4 text-sm text-aegis-muted">
            No debate output yet. Run a scan from the home page (backend on port 8000).
          </div>
        ) : (
          <div className="max-h-96 space-y-3 overflow-y-auto pr-1 text-sm">
            {debateFeed.map((entry) => {
              // ── Round divider ──────────────────────────────────────────────
              if (entry.role === 'round') {
                return (
                  <div key={entry.id} className="flex items-center gap-3 py-1">
                    <div className="h-px flex-1 bg-aegis-border" />
                    <span className="rounded-full border border-aegis-border bg-aegis-surface px-3 py-0.5 text-[10px] uppercase tracking-[0.15em] text-aegis-muted">
                      Round {entry.round}{entry.round === 0 ? ': Opening' : entry.round === 1 ? ': Mutual Responses' : ': Closing'}
                    </span>
                    <div className="h-px flex-1 bg-aegis-border" />
                  </div>
                )
              }

              // ── Prosecutor ─────────────────────────────────────────────────
              if (entry.role === 'prosecutor') {
                return (
                  <div key={entry.id} className="max-w-[92%] rounded-2xl bg-aegis-purple/20 p-4 text-aegis-text">
                    <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-aegis-purple">
                      🗡 Prosecutor
                    </p>
                    <ArgText text={entry.text} />
                    {entry.confidence && (
                      <p className="mt-2 text-[10px] text-aegis-purple/60">Confidence: {entry.confidence}</p>
                    )}
                  </div>
                )
              }

              // ── Defender ───────────────────────────────────────────────────
              if (entry.role === 'defender') {
                return (
                  <div key={entry.id} className="ml-auto max-w-[92%] rounded-2xl bg-aegis-cyan/20 p-4 text-aegis-text">
                    <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-aegis-cyan">
                      🛡 Defender
                    </p>
                    <ArgText text={entry.text} />
                    {entry.confidence && (
                      <p className="mt-2 text-[10px] text-aegis-cyan/60">Confidence: {entry.confidence}</p>
                    )}
                  </div>
                )
              }

              // ── Judge / Verdict card ────────────────────────────────────────
              if (entry.role === 'judge') {
                const verdictMatch = entry.text.match(/Verdict:\s*(\w+)/)
                const ratioMatch = entry.text.match(/Ratio:\s*([\d.]+)/)
                const explanationMatch = entry.text.match(/Explanation:\s*(.+)/)
                const parsedVerdict = verdictMatch?.[1] ?? null
                const parsedRatio = ratioMatch?.[1] ?? null
                const parsedExplanation = explanationMatch?.[1]?.trim() ?? null

                if (parsedVerdict) {
                  const isConfirmed = parsedVerdict === 'CONFIRMED'
                  return (
                    <div key={entry.id} className="w-full rounded-2xl border border-aegis-border bg-aegis-surface/80 p-5">
                      <p className="mb-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-aegis-cyan">⚖️ Judge Ruling</p>
                      <div className="flex flex-wrap items-center gap-3">
                        <span
                          className={`rounded-xl px-4 py-1.5 text-base font-bold tracking-wide ${
                            isConfirmed
                              ? 'bg-gradient-to-r from-aegis-purple to-aegis-cyan text-aegis-text'
                              : 'bg-aegis-muted/20 text-aegis-muted'
                          }`}
                        >
                          {parsedVerdict}
                        </span>
                        {parsedRatio && (
                          <span className="rounded-lg bg-aegis-border/60 px-3 py-1 font-mono text-sm text-aegis-text">
                            ratio {parsedRatio}
                          </span>
                        )}
                      </div>
                      {parsedExplanation && (
                        <p className="mt-3 text-sm leading-relaxed text-aegis-muted">
                          {parsedExplanation.length > 200
                            ? parsedExplanation.slice(0, 200) + '\u2026'
                            : parsedExplanation}
                        </p>
                      )}
                    </div>
                  )
                }

                return (
                  <div key={entry.id} className="grad-border w-full rounded-2xl bg-aegis-surface/60 p-4 text-aegis-text">
                    <p className="mb-2 text-[10px] font-semibold uppercase tracking-[0.14em] text-aegis-cyan">⚖️ Judge</p>
                    <ArgText text={entry.text} />
                  </div>
                )
              }

              return null
            })}
            {loadingScan && (
              <p className="text-center text-xs text-aegis-muted">Streaming agent output…</p>
            )}
            {debateFeed.length === 0 && !loadingScan && leadFinding && (
              <div className="space-y-3 text-sm text-aegis-muted">
                <p className="text-xs uppercase tracking-[0.12em]">
                  From last report (no live stream in this session)
                </p>
                <div className="max-w-[92%] rounded-2xl bg-aegis-purple/10 p-3 text-aegis-text">
                  <p className="mb-1 text-xs text-aegis-purple">Prosecutor</p>
                  <p className="whitespace-pre-wrap">{leadFinding.prosecutor}</p>
                </div>
                <div className="ml-auto max-w-[92%] rounded-2xl bg-aegis-cyan/10 p-3 text-right text-aegis-text">
                  <p className="mb-1 text-xs text-aegis-cyan">Defender</p>
                  <p className="whitespace-pre-wrap">{leadFinding.defender}</p>
                </div>
                <div className="rounded-2xl border border-aegis-border bg-aegis-surface/40 p-3 text-aegis-text">
                  <p className="mb-1 text-xs text-aegis-cyan">Judge</p>
                  <p className="whitespace-pre-wrap">{leadFinding.judge}</p>
                </div>
              </div>
            )}
          </div>
        )}

        <p className={`mt-4 text-xs ${sourceMatchesExecution ? 'text-sev-low' : 'text-sev-high'}`}>
          {sourceMatchesExecution
            ? 'Execution source matches the current input.'
            : 'Current input does not match last executed source.'}
        </p>

        {/* ── Live Logs with FRS/Risk badges ─────────────────────────────── */}
        <div className="mt-6 rounded-2xl border border-aegis-border bg-[#050810] p-4">
          <div className="mb-3 flex items-center gap-2 text-aegis-muted">
            <SquareTerminal size={16} />
            <span className="text-xs uppercase tracking-[0.14em]">Live Logs</span>
          </div>
          <div className="max-h-72 overflow-auto font-mono text-xs leading-6">
            {logs.map((log, i) => {
              const frsMatch = log.match(/FRS=([\d.]+).*Risk:\s*(\w+)/i)
              const riskColors = {
                CRITICAL: 'bg-sev-critical/20 text-sev-critical',
                HIGH: 'bg-sev-high/20 text-sev-high',
                MEDIUM: 'bg-sev-medium/20 text-sev-medium',
                LOW: 'bg-sev-low/20 text-sev-low',
              }
              return (
                <div key={i}>
                  <span className="text-aegis-cyan">{log}</span>
                  {frsMatch && (
                    <span
                      className={`ml-2 inline-block rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                        riskColors[(frsMatch[2] ?? '').toUpperCase()] ?? 'bg-aegis-muted/20 text-aegis-muted'
                      }`}
                    >
                      FRS {frsMatch[1]} · {frsMatch[2].toUpperCase()}
                    </span>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      </div>
    </section>
  )
}

// ── Human-review style maps ─────────────────────────────────────────────────
const feedbackStyle = {
  confirmed: 'border-sev-low/50 bg-sev-low/10 text-sev-low',
  dismissed: 'border-sev-critical/40 bg-sev-critical/10 text-sev-critical',
  flagged:   'border-sev-medium/50 bg-sev-medium/10 text-sev-medium',
}
const feedbackLabel = {
  confirmed: '✅ Confirmed by analyst',
  dismissed: '🚫 Dismissed — False Positive',
  flagged:   '🔍 Flagged for Human Review',
}

// ── Explanation renderer: separates calculation lines from prose ───────────────────
function isCalcLine(line) {
  const t = line.trim()
  // lines like "FRS = 6.59", "TCS = 0.9 * 1.0 = 0.9", "ratio: 828.00"
  return (
    /\d\s*[=\u00d7\u00f7+\-*/]\s*\d/.test(t) ||
    /=\s*[\d.]+\s*$/.test(t) ||
    /^[A-Za-z_\s]+[=:]\s*[\d.()+\-*/\s]+$/.test(t)
  )
}

function renderExplanation(text) {
  return text.split('\n').map((line, i) => {
    const t = line.trim()
    if (!t) return <div key={i} className="h-2" />
    if (isCalcLine(t)) {
      return (
        <div
          key={i}
          className="my-1.5 rounded-lg border border-aegis-border/60 bg-aegis-bg px-4 py-2 font-mono text-xs text-aegis-cyan"
        >
          {t}
        </div>
      )
    }
    return (
      <p key={i} className="text-sm leading-relaxed text-aegis-text">
        {t}
      </p>
    )
  })
}

function FindingCard({ finding, feedback, onFeedback, onRescan }) {
  const [showNote, setShowNote] = useState(false)
  const [draft, setDraft]     = useState(feedback?.note ?? '')
  const [submitted, setSubmitted] = useState(false)

  const decide = (status) => {
    onFeedback(finding.id, { status, note: draft })
    setShowNote(false)
    setSubmitted(false)
  }

  const handleSubmitRescan = () => {
    const fb = { status: feedback?.status ?? null, note: draft }
    onFeedback(finding.id, fb)
    onRescan([{ file: finding.file, cwe: finding.cwe, title: finding.title, analyst_decision: fb.status, analyst_note: fb.note }])
    setSubmitted(true)
    setShowNote(false)
  }

  const explanation = finding.judge || 'No AI explanation available for this finding.'

  return (
    <article className="glass-card rounded-2xl p-6 space-y-5">
      {/* ── Header ── */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="mb-1 text-[10px] uppercase tracking-widest text-aegis-cyan">
            {finding.cwe} · {finding.title}
          </p>
          <h3 className="text-lg font-semibold text-aegis-text">{finding.file}</h3>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className={`rounded-full px-3 py-1 text-xs font-semibold ${severityStyle[finding.severity] ?? 'bg-aegis-muted/20 text-aegis-muted'}`}>
            {finding.severity}
          </span>
          {feedback?.status && (
            <span className={`rounded-full border px-3 py-1 text-xs font-semibold ${feedbackStyle[feedback.status]}`}>
              {feedbackLabel[feedback.status]}
            </span>
          )}
        </div>
      </div>

      {/* ── AI explanation with isolated calc lines ── */}
      <div className="rounded-xl border border-aegis-border bg-aegis-surface/50 p-4 space-y-1">
        <p className="mb-3 text-[10px] uppercase tracking-widest text-aegis-muted">⚖️ AI Analysis &amp; Explanation</p>
        {renderExplanation(explanation)}
      </div>

      {/* ── Human-in-the-loop feedback ── */}
      <div className="rounded-xl border border-aegis-border bg-aegis-bg/60 p-4">
        <p className="mb-3 text-[10px] uppercase tracking-widest text-aegis-muted">👤 Human Review</p>
        <div className="flex flex-wrap gap-2">
          {[['confirmed','✅ Confirm','sev-low'], ['dismissed','🚫 False Positive','sev-critical'], ['flagged','🔍 Flag for Review','sev-medium']].map(([status, label, colour]) => (
            <button
              key={status}
              type="button"
              onClick={() => decide(status)}
              className={`rounded-lg border px-4 py-1.5 text-sm transition-all ${
                feedback?.status === status
                  ? `border-${colour}/50 bg-${colour}/20 text-${colour}`
                  : `border-aegis-border text-aegis-muted hover:border-${colour}/50 hover:text-${colour}`
              }`}
            >
              {label}
            </button>
          ))}
          <button
            type="button"
            onClick={() => setShowNote((p) => !p)}
            className="rounded-lg border border-aegis-border px-4 py-1.5 text-sm text-aegis-muted transition-all hover:text-aegis-text"
          >
            📝 {showNote ? 'Hide note' : 'Add note'}
          </button>
        </div>

        {showNote && (
          <div className="mt-3 space-y-2">
            <textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              rows={3}
              placeholder="Describe why you agree/disagree, any context the AI may have missed…"
              className="w-full resize-none rounded-lg border border-aegis-border bg-aegis-surface px-3 py-2 text-sm text-aegis-text outline-none placeholder:text-aegis-muted/50 focus:ring-1 focus:ring-aegis-cyan"
            />
          </div>
        )}

        {/* Submit & Rescan — the core human-in-the-loop action */}
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={handleSubmitRescan}
            disabled={!feedback?.status && !draft.trim()}
            className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-aegis-purple to-aegis-cyan px-5 py-2 text-sm font-semibold text-white shadow-[0_0_16px_rgba(0,212,255,0.25)] transition-all hover:shadow-[0_0_24px_rgba(0,212,255,0.4)] disabled:opacity-40"
          >
            🔄 Submit &amp; Rescan with Feedback
          </button>
          {submitted && (
            <span className="text-xs text-sev-low">✅ Feedback submitted — rescan started</span>
          )}
        </div>

        {feedback?.note && (
          <p className="mt-3 rounded-lg border border-aegis-border bg-aegis-surface/60 px-3 py-2 text-xs italic text-aegis-muted">
            📝 {feedback.note}
          </p>
        )}
      </div>
    </article>
  )
}


// ── Results page — locked until a scan has run ────────────────────────────────
function ResultsPage({ findings, report, hasScanned, sourceValue, onRescan }) {
  const [feedbackMap, setFeedbackMap] = useState({})

  const handleFeedback = (id, fb) =>
    setFeedbackMap((prev) => ({ ...prev, [id]: fb }))

  const confirmed = Object.values(feedbackMap).filter((f) => f.status === 'confirmed').length
  const dismissed = Object.values(feedbackMap).filter((f) => f.status === 'dismissed').length
  const flagged   = Object.values(feedbackMap).filter((f) => f.status === 'flagged').length
  const reviewed  = confirmed + dismissed + flagged

  /** Build a flat feedback list and trigger a fresh scan that incorporates it. */
  const handleRescanAll = () => {
    const feedbackList = findings
      .filter((f) => feedbackMap[f.id]?.status)
      .map((f) => ({
        file: f.file,
        cwe: f.cwe,
        title: f.title,
        analyst_decision: feedbackMap[f.id].status,
        analyst_note: feedbackMap[f.id].note || '',
      }))
    onRescan(feedbackList)
  }

  if (!hasScanned) {
    return (
      <section className="mx-auto flex min-h-[calc(100vh-72px)] w-full max-w-[1400px] flex-col items-center justify-center gap-6 px-6 py-8">
        <div className="glass-card flex w-full max-w-xl flex-col items-center gap-5 rounded-3xl p-12 text-center">
          <div className="grid h-20 w-20 place-content-center rounded-full border border-aegis-border bg-aegis-surface text-aegis-muted">
            <Shield size={36} className="opacity-40" />
          </div>
          <div>
            <h2 className="text-2xl font-semibold text-aegis-text">No results yet</h2>
            <p className="mt-2 text-sm text-aegis-muted">
              Run a scan first. Results will appear here once the pipeline completes.
            </p>
          </div>
          <div className="h-px w-full bg-aegis-border" />
          <p className="text-xs text-aegis-muted">
            Go to <span className="text-aegis-cyan">Scan</span> → enter a GitHub URL or import a
            local file / folder → click{' '}
            <span className="text-aegis-cyan">Run Scan</span>.
          </p>
        </div>
      </section>
    )
  }

  return (
    <section className="mx-auto min-h-[calc(100vh-72px)] w-full max-w-4xl px-6 py-8">
      {/* ── Summary bar ── */}
      <div className="mb-6 rounded-2xl border border-transparent bg-[linear-gradient(#0F1528,#0F1528)_padding-box,linear-gradient(90deg,#7B3FE4,#00D4FF)_border-box] p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-aegis-text">Security Report</h2>
            <p className="mt-1 text-sm text-aegis-muted">
              {findings.length} finding{findings.length !== 1 ? 's' : ''}  · 
              {reviewed} of {findings.length} reviewed
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <span className="text-sm text-sev-low">✅ {confirmed} confirmed</span>
            <span className="text-sm text-sev-critical">🚫 {dismissed} dismissed</span>
            <span className="text-sm text-sev-medium">🔍 {flagged} flagged</span>
            {reviewed > 0 && (
              <button
                type="button"
                onClick={handleRescanAll}
                className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-aegis-purple to-aegis-cyan px-4 py-2 text-sm font-semibold text-white shadow-[0_0_16px_rgba(0,212,255,0.25)] transition-all hover:shadow-[0_0_24px_rgba(0,212,255,0.4)]"
              >
                🔄 Rescan with All Feedback
              </button>
            )}
          </div>
        </div>
      </div>

      {findings.length === 0 ? (
        <div className="glass-card rounded-2xl p-8 text-center text-aegis-muted">
          Pipeline ran but returned no findings. Check logs on the Pipeline page.
        </div>
      ) : (
        <div className="space-y-5">
          {findings.map((finding) => (
            <FindingCard
              key={finding.id}
              finding={finding}
              feedback={feedbackMap[finding.id]}
              onFeedback={handleFeedback}
              onRescan={onRescan}
            />
          ))}
        </div>
      )}
    </section>
  )
}




// ── Root App ──────────────────────────────────────────────────────────────────
function App() {
  const [view, setView] = useState('scan')
  const [sourceType, setSourceType] = useState('GitHub Repo')
  const [sourceValue, setSourceValue] = useState('') // ← always starts empty
  const [report, setReport] = useState(reportTemplate)
  const [reportStatus, setReportStatus] = useState('Waiting for first execution report')
  const [scanLogs, setScanLogs] = useState([])
  const [debateFeed, setDebateFeed] = useState([])
  const [loadingScan, setLoadingScan] = useState(false)
  const [loadingReport, setLoadingReport] = useState(false)
  const [hasScanned, setHasScanned] = useState(false) // ← gate for Results page

  const refreshReport = useCallback(async () => {
    setLoadingReport(true)
    try {
      const response = await fetch(`/api/report?t=${Date.now()}`, { cache: 'no-store' })
      if (!response.ok) throw new Error(`HTTP ${response.status}`)
      const data = await response.json()
      setReport({
        timestamp: data?.timestamp ?? '',
        source: data?.source ?? '',
        total_findings: data?.total_findings ?? 0,
        findings: Array.isArray(data?.findings) ? data.findings : [],
        scanned_files: data?.scanned_files ?? 0,
      })
      setReportStatus(
        data?.timestamp ? 'Execution report loaded' : 'Report loaded but contains no execution yet',
      )
    } catch {
      setReport(reportTemplate)
      setReportStatus('Execution report not found. Run pipeline first.')
    } finally {
      setLoadingReport(false)
    }
  }, [])

  useEffect(() => {
    const timer = setTimeout(() => refreshReport(), 0)
    return () => clearTimeout(timer)
  }, [refreshReport])

  const liveFindings = useMemo(() => {
    if (!Array.isArray(report.findings)) return []
    return report.findings.map(mapReportFinding)
  }, [report.findings])

  const handleRun = async (humanFeedback = []) => {
    const feedbackList = Array.isArray(humanFeedback) ? humanFeedback : []
    if (!sourceValue.trim()) return
    setView('pipeline')
    setLoadingScan(true)
    setScanLogs([])
    setDebateFeed([])
    setReportStatus(feedbackList.length > 0 ? 'Re-scanning with analyst feedback…' : 'Running scan (streaming)…')
    try {
      const response = await fetch('/api/scan/stream', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: sourceValue.trim(), human_feedback: feedbackList }),
      })
      if (!response.ok) throw new Error(`HTTP ${response.status}`)

      await consumeScanStream(response, (event) => {
        if (event.type === 'log' && typeof event.line === 'string') {
          setScanLogs((prev) => [...prev, event.line].slice(-1200))
          setDebateFeed((prev) => appendDebateFeed(prev, event.line))
        } else if (event.type === 'done' && event.report) {
          setReport({
            timestamp: event.report?.timestamp ?? '',
            source: event.report?.source ?? '',
            total_findings: event.report?.total_findings ?? 0,
            findings: Array.isArray(event.report?.findings) ? event.report.findings : [],
            scanned_files: event.report?.scanned_files ?? 0,
          })
          setHasScanned(true)
          const code = event.exit_code
          setReportStatus(
            code === 0 || code === 1 || code === 2
              ? `Scan finished (exit ${code}). Report updated.`
              : `Scan finished with exit code ${code}`,
          )
        } else if (event.type === 'error') {
          setReportStatus(`Stream error: ${event.message ?? 'unknown'}`)
        }
      })
    } catch {
      setReportStatus('Failed to run scan. Ensure backend is running on :8000')
    } finally {
      setLoadingScan(false)
    }
  }

  /** Called from ResultsPage when analyst submits feedback — re-runs scan with context. */
  const handleRescanWithFeedback = (feedbackList) => {
    handleRun(feedbackList)
  }

  // ── Pipeline-complete banner state ─────────────────────────────────────────
  const pipelineComplete = scanLogs.some((line) => line.includes('=== Pipeline Complete ==='))
  const [bannerDismissed, setBannerDismissed] = useState(false)
  // Reset banner whenever a new scan starts
  useEffect(() => { setBannerDismissed(false) }, [loadingScan])

  return (
    <div className="min-h-screen bg-aegis-bg">
      <TopNav view={view} setView={setView} />

      {/* ── Pipeline-complete sticky banner ──────────────────────────────── */}
      {pipelineComplete && !bannerDismissed && (
        <div className="sticky top-[57px] z-50 flex items-center justify-between gap-4 bg-gradient-to-r from-aegis-purple/90 to-aegis-cyan/90 px-6 py-2.5 backdrop-blur-md">
          <span className="text-sm font-semibold text-white">
            ✅ Scan complete — {liveFindings.length} finding{liveFindings.length !== 1 ? 's' : ''}
          </span>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setView('results')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-white/20 px-3 py-1 text-sm font-medium text-white transition hover:bg-white/30"
            >
              View Results <ArrowRight size={14} />
            </button>
            <button
              type="button"
              onClick={() => setBannerDismissed(true)}
              className="text-white/70 hover:text-white"
              aria-label="Dismiss"
            >
              ✕
            </button>
          </div>
        </div>
      )}

      {view === 'scan' && (
        <ScanPage
          sourceType={sourceType}
          setSourceType={setSourceType}
          sourceValue={sourceValue}
          setSourceValue={setSourceValue}
          onRun={handleRun}
          loadingScan={loadingScan}
        />
      )}
      {view === 'pipeline' && (
        <PipelinePage
          findings={liveFindings}
          report={report}
          sourceValue={sourceValue}
          refreshReport={refreshReport}
          loadingReport={loadingReport}
          scanLogs={scanLogs}
          debateFeed={debateFeed}
          loadingScan={loadingScan}
        />
      )}
      {view === 'results' && (
        <ResultsPage
          findings={liveFindings}
          report={report}
          hasScanned={hasScanned}
          sourceValue={sourceValue}
          onRescan={handleRescanWithFeedback}
        />
      )}

      {/* floating results shortcut */}
      <button
        type="button"
        onClick={() => setView('results')}
        className="fixed bottom-5 right-5 inline-flex items-center gap-2 rounded-full border border-aegis-border bg-aegis-surface px-4 py-2 text-sm text-aegis-cyan transition-all duration-200 hover:border-aegis-cyan"
      >
        <Bot size={16} />
        Results
      </button>

      {/* status footer */}
      <div className="fixed bottom-5 left-5 space-y-1 text-xs text-aegis-muted">
        <div>Dark mode only · Aegis Quant Dashboard</div>
        <div>{reportStatus}</div>
      </div>
    </div>
  )
}

export default App