import React, { useEffect, useRef, useState } from 'react'
import {
  Bot,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eraser,
  Play,
  Plus,
  RotateCcw,
  Search,
  Send,
  ShieldAlert,
  Square,
  Trash2,
} from 'lucide-react'
import api from '../services/api'
import { SourceProvenanceBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'
import VoiceControls from './VoiceControls'

const SUGGESTED_PROMPTS = [
  'How many active incidents do we have?',
  'Why was INC-001 classified as critical?',
  'Investigate 185.220.101.44',
  'What is MITRE ATT&CK?',
]

const CONF_BADGE = {
  high: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/40',
  medium: 'bg-[#F59E0B]/15 text-[#FBBF24] border-[#F59E0B]/40',
  low: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/40',
  insufficient_evidence: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/40',
}

export default function SecurityAssistantConsole({
  compact = false,
  defaultIncidentCode = '',
}) {
  const [sessions, setSessions] = useState([])
  const [activeSession, setActiveSession] = useState(null)
  const [messages, setMessages] = useState([])
  const [incidents, setIncidents] = useState([])
  const [selectedIncident, setSelectedIncident] = useState(defaultIncidentCode)
  const [searchTerm, setSearchTerm] = useState('')
  const [input, setInput] = useState('')
  const [delegateAgents, setDelegateAgents] = useState(false)
  const [sending, setSending] = useState(false)
  const [lastFailedPrompt, setLastFailedPrompt] = useState('')
  const [confirmClear, setConfirmClear] = useState(false)
  const [expandedMap, setExpandedMap] = useState({})
  const [copiedId, setCopiedId] = useState(null)
  const [error, setError] = useState('')
  const abortRef = useRef(null)

  const loadSessions = async (q = '') => {
    try {
      const res = await api.get('/api/chat/sessions', { params: q ? { q } : {} })
      const list = res.data.sessions || []
      setSessions(list)
      if (!activeSession && list.length > 0) {
        selectSession(list[0])
      }
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to load assistant sessions')
    }
  }

  const selectSession = async (sess) => {
    setActiveSession(sess)
    if (sess.incident_code && !defaultIncidentCode) {
      setSelectedIncident(sess.incident_code)
    }
    try {
      const res = await api.get(`/api/chat/sessions/${sess.id}/messages`)
      setMessages(res.data.messages || [])
    } catch {
      setMessages([])
    }
  }

  useEffect(() => {
    loadSessions()
    api
      .get('/api/incidents')
      .then((res) => setIncidents(res.data.incidents || []))
      .catch(() => {})
  }, [])

  useEffect(() => {
    if (defaultIncidentCode) {
      setSelectedIncident(defaultIncidentCode)
    }
  }, [defaultIncidentCode])

  const handleNewSession = async () => {
    try {
      const res = await api.post('/api/chat/sessions', {
        title: selectedIncident ? `${selectedIncident} Analyst Console` : 'SOC Investigation Console',
        incident_code: selectedIncident || null,
      })
      await loadSessions(searchTerm)
      setActiveSession(res.data)
      setMessages([])
    } catch (err) {
      setError(err?.response?.data?.detail || 'Unable to create session')
    }
  }

  const handleDeleteSession = async (sessId) => {
    try {
      await api.delete(`/api/chat/sessions/${sessId}`)
      const next = sessions.filter((s) => s.id !== sessId)
      setSessions(next)
      if (activeSession?.id === sessId) {
        setActiveSession(next[0] || null)
        if (next[0]) selectSession(next[0])
        else setMessages([])
      }
    } catch {
      // ignore
    }
  }

  const handleClearSession = async () => {
    if (!activeSession) return
    try {
      await api.delete(`/api/chat/sessions/${activeSession.id}/messages`)
      setMessages([])
      setConfirmClear(false)
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to clear conversation')
    }
  }

  const handleStopGeneration = () => {
    if (abortRef.current) {
      abortRef.current.abort()
      abortRef.current = null
      setSending(false)
    }
  }

  const handleSend = async (promptText) => {
    const text = (promptText ?? input).trim()
    if (!text || sending) return
    setSending(true)
    setError('')
    setLastFailedPrompt('')
    if (!promptText) setInput('')

    const controller = new AbortController()
    abortRef.current = controller

    try {
      let res
      if (activeSession) {
        res = await api.post(
          `/api/chat/sessions/${activeSession.id}/messages`,
          {
            content: text,
            incident_code: selectedIncident || null,
            delegate_agents: delegateAgents,
          },
          { signal: controller.signal }
        )
        await selectSession(activeSession)
      } else {
        res = await api.post(
          '/api/chat/ask',
          {
            content: text,
            incident_code: selectedIncident || null,
            delegate_agents: delegateAgents,
          },
          { signal: controller.signal }
        )
        await loadSessions(searchTerm)
        const msgRes = await api.get(`/api/chat/sessions/${res.data.session_id}/messages`)
        setActiveSession({
          id: res.data.session_id,
          session_code: res.data.session_code,
          title: text.slice(0, 50),
        })
        setMessages(msgRes.data.messages || [])
      }
    } catch (err) {
      if (err?.name === 'CanceledError' || err?.code === 'ERR_CANCELED') {
        setError('Generation stopped by analyst.')
      } else {
        setError(err?.response?.data?.detail || 'Assistant request failed')
        setLastFailedPrompt(text)
      }
    } finally {
      abortRef.current = null
      setSending(false)
    }
  }

  const copyMessage = (id, text) => {
    navigator.clipboard.writeText(text)
    setCopiedId(id)
    setTimeout(() => setCopiedId(null), 1500)
  }

  const exportTranscript = () => {
    const md = messages
      .map((m) => `### [${m.sender.toUpperCase()}] ${formatUtc(m.created_at)}\n\n${m.content}\n`)
      .join('\n---\n\n')
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${activeSession?.session_code || 'soc-assistant'}.md`
    a.click()
    URL.revokeObjectURL(url)
  }

  const lastAssistantMsg = [...messages].reverse().find((m) => m.sender === 'assistant')

  return (
    <div
      className={`grid ${
        compact ? 'grid-cols-1 h-full' : 'grid-cols-12 h-[calc(100vh-116px)]'
      } gap-3`}
    >
      {!compact && (
        <div className="col-span-3 soc-panel flex flex-col overflow-hidden">
          <div className="soc-panel-header px-3 py-2 flex items-center justify-between">
            <span className="text-[11px] font-mono uppercase tracking-wider text-[#94A8C4]">
              Analyst Sessions
            </span>
            <button
              onClick={handleNewSession}
              className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono bg-[#132238] hover:bg-[#1B2D47] border border-[#2B4C78] text-[#22D3EE] rounded-[2px]"
            >
              <Plus className="w-3 h-3" /> New
            </button>
          </div>
          <div className="p-2 border-b border-[#1B2D47]">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[#5F7492] absolute left-2.5 top-2" />
              <input
                value={searchTerm}
                onChange={(e) => {
                  setSearchTerm(e.target.value)
                  loadSessions(e.target.value)
                }}
                placeholder="Filter sessions..."
                className="soc-input w-full pl-8 pr-2.5 py-1 text-[12px]"
              />
            </div>
          </div>
          <div className="flex-1 overflow-y-auto divide-y divide-[#1B2D47]/60">
            {sessions.map((s) => (
              <div
                key={s.id}
                onClick={() => selectSession(s)}
                className={`px-3 py-2.5 cursor-pointer flex items-start justify-between gap-2 transition-colors ${
                  activeSession?.id === s.id ? 'bg-[#132238] border-l-2 border-l-[#22D3EE]' : 'hover:bg-[#132238]/50'
                }`}
              >
                <div className="min-w-0">
                  <div className="text-[12px] font-medium text-[#E6EEF8] truncate">{s.title}</div>
                  <div className="mt-0.5 flex items-center gap-2 text-[10px] font-mono text-[#5F7492]">
                    <span>{s.session_code}</span>
                    {s.incident_code && <span className="text-[#22D3EE]">{s.incident_code}</span>}
                  </div>
                </div>
                <button
                  onClick={(e) => {
                    e.stopPropagation()
                    handleDeleteSession(s.id)
                  }}
                  title="Delete session"
                  className="text-[#5F7492] hover:text-[#EF4444] p-0.5"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className={`${compact ? 'col-span-1' : 'col-span-9'} soc-panel flex flex-col overflow-hidden`}>
        {/* Console Header */}
        <div className="soc-panel-header px-3.5 py-2 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-[#22D3EE]" />
            <span className="text-[12px] font-semibold uppercase tracking-wider text-[#E6EEF8]">
              CyberSentinel Security Assistant
            </span>
            {sending && (
              <span className="px-1.5 py-0.5 text-[10px] font-mono bg-[#22D3EE]/15 border border-[#22D3EE]/40 text-[#22D3EE] rounded-[2px]">
                EXECUTING TOOLS...
              </span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <select
              value={selectedIncident}
              onChange={(e) => setSelectedIncident(e.target.value)}
              className="soc-input px-2 py-1 text-[11px] font-mono"
            >
              <option value="">Context: Global SOC</option>
              {incidents.map((inc) => (
                <option key={inc.incident_code} value={inc.incident_code}>
                  {inc.incident_code} ({inc.severity.toUpperCase()})
                </option>
              ))}
            </select>
            <label className="inline-flex items-center gap-1.5 text-[11px] font-mono text-[#94A8C4] cursor-pointer">
              <input
                type="checkbox"
                checked={delegateAgents}
                onChange={(e) => setDelegateAgents(e.target.checked)}
                className="accent-[#22D3EE]"
              />
              Delegate Agents
            </label>
            {activeSession && messages.length > 0 && (
              <>
                <button
                  type="button"
                  onClick={() => setConfirmClear(true)}
                  className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono bg-[#0E192B] hover:bg-[#132238] border border-[#1B2D47] text-[#94A8C4] rounded-[2px]"
                  title="Clear conversation"
                >
                  <Eraser className="w-3 h-3" /> Clear
                </button>
                <button
                  type="button"
                  onClick={exportTranscript}
                  className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono bg-[#132238] hover:bg-[#1B2D47] border border-[#1B2D47] text-[#94A8C4] rounded-[2px]"
                >
                  <Download className="w-3 h-3" /> Export
                </button>
              </>
            )}
          </div>
        </div>

        {/* Clear confirmation banner */}
        {confirmClear && (
          <div className="px-3.5 py-2 bg-[#EF4444]/10 border-b border-[#EF4444]/40 flex items-center justify-between text-[11px] font-mono">
            <span className="text-[#F87171]">Clear all messages in {activeSession?.session_code}?</span>
            <div className="flex gap-2">
              <button onClick={handleClearSession} className="px-2 py-0.5 bg-[#EF4444] text-white rounded-[2px]">
                Confirm Clear
              </button>
              <button onClick={() => setConfirmClear(false)} className="px-2 py-0.5 bg-[#0E192B] border border-[#1B2D47] text-[#94A8C4] rounded-[2px]">
                Cancel
              </button>
            </div>
          </div>
        )}

        {/* Notice banner */}
        <div className="px-3.5 py-1.5 bg-[#09111E] border-b border-[#1B2D47] flex items-center justify-between text-[11px] text-[#94A8C4]">
          <span>
            Grounded in live MySQL SOC records, ML models, and LangGraph tools. Sensitive actions require human approval.
          </span>
          {activeSession && (
            <span className="font-mono text-[10px] text-[#5F7492]">{activeSession.session_code}</span>
          )}
        </div>

        {/* Message Stream */}
        <div className="flex-1 overflow-y-auto p-3.5 space-y-3 bg-[#070D18]">
          {messages.length === 0 && (
            <div className="border border-dashed border-[#1B2D47] p-4 bg-[#0B1525]">
              <div className="text-[12px] font-mono uppercase tracking-wider text-[#22D3EE] mb-2">
                Suggested SOC Queries
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {SUGGESTED_PROMPTS.map((p) => (
                  <button
                    key={p}
                    onClick={() => handleSend(p)}
                    className="text-left px-3 py-2 bg-[#0E192B] hover:bg-[#132238] border border-[#1B2D47] text-[12px] font-mono text-[#E6EEF8] rounded-[2px] flex items-center gap-2"
                  >
                    <Play className="w-3 h-3 text-[#22D3EE] shrink-0" />
                    <span className="truncate">{p}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((m) => {
            const isUser = m.sender === 'user'
            const sp = m.structured_payload
            const confCat = sp?.confidence_category || 'medium'
            const isExpanded = Boolean(expandedMap[m.id])

            return (
              <div
                key={m.id}
                className={`border rounded-[3px] ${
                  isUser ? 'bg-[#0E192B] border-[#2B4C78]' : 'bg-[#0A1424] border-[#1B2D47]'
                }`}
              >
                <div className="px-3 py-1.5 border-b border-[#1B2D47] bg-[#0B1525] flex items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                    <span className={isUser ? 'text-[#3B82F6] font-semibold' : 'text-[#22D3EE] font-semibold'}>
                      {isUser ? 'ANALYST QUERY' : 'CYBERSENTINEL ASSISTANT'}
                    </span>
                    {!isUser && <SourceProvenanceBadge source={m.model_mode} />}
                    {!isUser && sp?.confidence_category && (
                      <span className={`px-1.5 py-0.5 text-[10px] border rounded-[2px] uppercase ${CONF_BADGE[confCat] || CONF_BADGE.medium}`}>
                        conf: {confCat.replaceAll('_', ' ')}
                      </span>
                    )}
                    {!isUser && sp?.intent && (
                      <span className="text-[10px] text-[#5F7492]">route:{sp.intent}</span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-mono text-[#5F7492]">
                      {formatUtc(m.created_at)}
                    </span>
                    <button
                      onClick={() => copyMessage(m.id, m.content)}
                      className="text-[#5F7492] hover:text-[#E6EEF8]"
                      title="Copy text"
                    >
                      <Copy className="w-3 h-3" />
                    </button>
                    {copiedId === m.id && (
                      <span className="text-[10px] font-mono text-[#10B981]">COPIED</span>
                    )}
                  </div>
                </div>

                <div className="p-3 space-y-2.5">
                  <pre className="whitespace-pre-wrap font-sans text-[13px] leading-relaxed text-[#E6EEF8]">
                    {m.content}
                  </pre>

                  {!isUser && (m.evidence_refs?.length > 0 || sp?.tools_executed?.length > 0) && (
                    <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                      {(sp?.tools_executed || []).map((t) => (
                        <span key={t} className="px-1.5 py-0.5 bg-[#0E192B] border border-[#1B2D47] text-[#94A8C4] rounded-[2px]">
                          tool:{t}
                        </span>
                      ))}
                      {(m.evidence_refs || []).map((ref, idx) => (
                        <span key={idx} className="px-1.5 py-0.5 bg-[#132238] border border-[#2B4C78] text-[#22D3EE] rounded-[2px]">
                          {ref.type}:{ref.id}
                        </span>
                      ))}
                    </div>
                  )}

                  {sp && (sp.incident_summary || sp.supporting_evidence?.length > 0 || sp.required_approvals?.length > 0) && (
                    <div className="border border-[#1B2D47] bg-[#09111E] p-2.5 space-y-2 text-[12px]">
                      <button
                        type="button"
                        onClick={() => setExpandedMap((prev) => ({ ...prev, [m.id]: !prev[m.id] }))}
                        className="w-full flex items-center justify-between text-[11px] font-mono uppercase text-[#22D3EE]"
                      >
                        <span>Structured Investigation Findings & Provenance</span>
                        {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                      </button>

                      {isExpanded && (
                        <div className="space-y-2 pt-1 border-t border-[#1B2D47]">
                          {sp.incident_summary && (
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                              <div>
                                <div className="text-[10px] font-mono uppercase text-[#5F7492]">Incident Summary</div>
                                <div className="text-[#E6EEF8] font-medium">{sp.incident_summary}</div>
                              </div>
                              <div>
                                <div className="text-[10px] font-mono uppercase text-[#5F7492]">Classification & Risk</div>
                                <div className="text-[#F87171] font-mono">{sp.threat_classification}</div>
                                <div className="text-[#FBBF24] font-mono text-[11px]">{sp.risk_assessment}</div>
                              </div>
                            </div>
                          )}

                          {sp.ml_prediction && (
                            <div>
                              <div className="text-[10px] font-mono uppercase text-[#5F7492]">ML Prediction</div>
                              <div className="font-mono text-[#22D3EE] text-[11px]">{sp.ml_prediction}</div>
                            </div>
                          )}

                          {sp.supporting_evidence?.length > 0 && (
                            <div>
                              <div className="text-[10px] font-mono uppercase text-[#5F7492] mb-1">Supporting Evidence</div>
                              <ul className="space-y-0.5 font-mono text-[11px] text-[#94A8C4]">
                                {sp.supporting_evidence.map((ev, idx) => (
                                  <li key={idx}>• {ev}</li>
                                ))}
                              </ul>
                            </div>
                          )}

                          {sp.required_approvals?.length > 0 && (
                            <div className="pt-1 border-t border-[#1B2D47]">
                              <div className="text-[10px] font-mono uppercase text-[#F59E0B] flex items-center gap-1 mb-1">
                                <ShieldAlert className="w-3 h-3" /> Required Human Approvals
                              </div>
                              <ul className="space-y-0.5 font-mono text-[11px] text-[#E6EEF8]">
                                {sp.required_approvals.map((app, idx) => (
                                  <li key={idx}>• {app}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}

                  {m.agent_calls?.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {m.agent_calls.map((c, idx) => (
                        <span
                          key={idx}
                          className="px-2 py-0.5 text-[10px] font-mono bg-[#132238] border border-[#1B2D47] text-[#22D3EE] rounded-[2px]"
                        >
                          {c.agent_name} ({c.duration_ms}ms)
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )
          })}

          {error && (
            <div className="p-2.5 border border-[#EF4444]/40 bg-[#EF4444]/10 text-[#F87171] text-[12px] font-mono flex items-center justify-between gap-2">
              <span>{error}</span>
              {lastFailedPrompt && (
                <button
                  type="button"
                  onClick={() => handleSend(lastFailedPrompt)}
                  className="px-2 py-0.5 bg-[#EF4444]/20 border border-[#EF4444]/50 text-[#F87171] rounded-[2px] inline-flex items-center gap-1"
                >
                  <RotateCcw className="w-3 h-3" /> Retry
                </button>
              )}
            </div>
          )}
        </div>

        {/* Voice Intelligence Bar */}
        <VoiceControls
          sessionId={activeSession?.id}
          onTranscriptReady={(txt) => setInput(txt)}
          onSubmitTranscript={(txt) => handleSend(txt)}
          lastAssistantText={lastAssistantMsg?.content || ''}
          isProcessing={sending}
        />

        {/* Input Bar */}
        <form
          onSubmit={(e) => {
            e.preventDefault()
            handleSend()
          }}
          className="p-2.5 border-t border-[#1B2D47] bg-[#0B1525] flex items-center gap-2"
        >
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder={
              selectedIncident
                ? `Ask about ${selectedIncident}, investigate an IP/URL/domain, or request next steps...`
                : 'Enter SOC query (e.g. "How many active incidents do we have?" or "Investigate 185.220.101.44")...'
            }
            className="soc-input flex-1 px-3 py-2 text-[13px] font-mono"
          />
          {sending ? (
            <button
              type="button"
              onClick={handleStopGeneration}
              className="px-3.5 py-2 bg-[#EF4444]/20 hover:bg-[#EF4444]/30 border border-[#EF4444]/50 text-[#F87171] text-[12px] font-mono font-semibold uppercase tracking-wider rounded-[2px] inline-flex items-center gap-1.5"
            >
              <Square className="w-3.5 h-3.5" /> Stop
            </button>
          ) : (
            <button
              type="submit"
              disabled={!input.trim()}
              className="px-3.5 py-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white text-[12px] font-mono font-semibold uppercase tracking-wider rounded-[2px] inline-flex items-center gap-1.5"
            >
              <Send className="w-3.5 h-3.5" /> Execute
            </button>
          )}
        </form>
      </div>
    </div>
  )
}
