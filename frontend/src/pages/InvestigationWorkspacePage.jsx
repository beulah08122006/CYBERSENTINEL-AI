import React, { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { FileDown, Play, Plus } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { useSocSocket } from '../contexts/SocSocketContext'
import SecurityAssistantConsole from '../chatbot/SecurityAssistantConsole'
import { Panel, SeverityBadge, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

export default function InvestigationWorkspacePage() {
  const { canAct } = useAuth()
  const { lastEvent, pollTick } = useSocSocket()
  const [searchParams] = useSearchParams()
  const [investigations, setInvestigations] = useState([])
  const [selectedCode, setSelectedCode] = useState(searchParams.get('incident') || 'INC-001')
  const [detail, setDetail] = useState(null)
  const [tab, setTab] = useState('timeline')
  const [noteTitle, setNoteTitle] = useState('')
  const [noteDetails, setNoteDetails] = useState('')
  const [running, setRunning] = useState(false)

  const loadList = async () => {
    const res = await api.get('/api/investigations')
    const list = res.data.investigations || []
    setInvestigations(list)
    if (!selectedCode && list.length) setSelectedCode(list[0].incident_code)
  }

  const loadDetail = async (code) => {
    if (!code) return
    try {
      const res = await api.get(`/api/incidents/${code}`)
      setDetail(res.data)
    } catch {
      setDetail(null)
    }
  }

  useEffect(() => {
    loadList()
    if (selectedCode) loadDetail(selectedCode)
  }, [lastEvent, pollTick])

  useEffect(() => {
    const paramInc = searchParams.get('incident')
    if (paramInc) setSelectedCode(paramInc.toUpperCase())
  }, [searchParams])

  useEffect(() => {
    loadDetail(selectedCode)
  }, [selectedCode])

  const handleAddNote = async (e) => {
    e.preventDefault()
    if (!noteTitle.trim() || !noteDetails.trim()) return
    await api.post(`/api/investigations/${selectedCode}/notes`, {
      title: noteTitle,
      details: noteDetails,
    })
    setNoteTitle('')
    setNoteDetails('')
    loadDetail(selectedCode)
  }

  const handleReinvestigate = async () => {
    setRunning(true)
    try {
      await api.post('/api/investigations/start', {
        incident_code: selectedCode,
        category: detail?.incident?.category || 'general',
      })
      await loadDetail(selectedCode)
    } finally {
      setRunning(false)
    }
  }

  const handleDownloadPdf = async () => {
    const res = await api.get(`/api/reports/${selectedCode}/pdf`, { responseType: 'blob' })
    const url = URL.createObjectURL(res.data)
    const a = document.createElement('a')
    a.href = url
    a.download = `${selectedCode}_CyberSentinel_Report.pdf`
    a.click()
    URL.revokeObjectURL(url)
  }

  const inc = detail?.incident

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Investigation Workspace</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            FORENSIC TIMELINE · ATTACK SEQUENCE · AGENT FINDINGS · CONTEXTUAL ASSISTANT
          </p>
        </div>
        {inc && (
          <div className="flex items-center gap-2">
            {canAct && (
              <button
                onClick={handleReinvestigate}
                disabled={running}
                className="px-2.5 py-1 bg-[#132238] border border-[#2B4C78] text-[#22D3EE] text-[11px] font-mono uppercase rounded-[2px] inline-flex items-center gap-1.5"
              >
                <Play className="w-3 h-3" /> {running ? 'Running Agents...' : 'Re-Run 7-Agent Investigation'}
              </button>
            )}
            <button
              onClick={handleDownloadPdf}
              className="px-2.5 py-1 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-[11px] font-mono uppercase rounded-[2px] inline-flex items-center gap-1.5"
            >
              <FileDown className="w-3.5 h-3.5" /> Export PDF Report
            </button>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Incident Queue */}
        <Panel title="Active Cases" className="lg:col-span-3">
          <div className="space-y-1.5 max-h-[600px] overflow-y-auto">
            {investigations.map((item) => (
              <div
                key={item.incident_code}
                onClick={() => setSelectedCode(item.incident_code)}
                className={`p-2.5 border cursor-pointer rounded-[2px] ${
                  selectedCode === item.incident_code
                    ? 'bg-[#132238] border-[#22D3EE]'
                    : 'bg-[#09111E] border-[#1B2D47] hover:bg-[#132238]/50'
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[12px] text-[#22D3EE] font-semibold">{item.incident_code}</span>
                  <SeverityBadge severity={item.severity} />
                </div>
                <div className="mt-1 text-[12px] text-[#E6EEF8] line-clamp-2">{item.title}</div>
                <div className="mt-1 flex items-center justify-between text-[10px] font-mono text-[#5F7492]">
                  <span>Risk {item.risk_score}</span>
                  <StatusBadge status={item.status} />
                </div>
              </div>
            ))}
          </div>
        </Panel>

        {/* Center/Right: Case Detail Cockpit */}
        <div className="lg:col-span-9 space-y-3">
          {inc && (
            <>
              <Panel
                title={`${inc.incident_code} — ${inc.title}`}
                subtitle={`Category: ${inc.category.toUpperCase()} · Confidence: ${Math.round(inc.confidence_score * 100)}%`}
                right={
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={inc.severity} />
                    <StatusBadge status={inc.status} />
                    <span className="px-2 py-0.5 bg-[#09111E] border border-[#1B2D47] font-mono text-[11px] text-[#FBBF24]">
                      RISK {inc.risk_score}/100
                    </span>
                  </div>
                }
              >
                <p className="text-[12px] text-[#94A8C4] mb-3">{inc.description}</p>

                {/* Attack Sequence Visualization */}
                {inc.attack_sequence?.length > 0 && (
                  <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                    {inc.attack_sequence.map((st, idx) => (
                      <div key={idx} className="p-2 bg-[#09111E] border border-[#1B2D47]">
                        <div className="text-[10px] font-mono text-[#22D3EE]">
                          STEP {st.step || idx + 1} · {String(st.stage).toUpperCase()}
                        </div>
                        <div className="mt-1 text-[11px] text-[#E6EEF8]">{st.detail}</div>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>

              {/* Workspace Tabs */}
              <div className="flex gap-1 border-b border-[#1B2D47]">
                {[
                  { id: 'timeline', label: `Timeline & Notes (${detail.timeline.length})` },
                  { id: 'findings', label: `Agent Findings (${detail.findings.length})` },
                  { id: 'assistant', label: 'Incident Assistant' },
                ].map((t) => (
                  <button
                    key={t.id}
                    onClick={() => setTab(t.id)}
                    className={`px-3 py-1.5 text-[11px] font-mono uppercase border-b-2 ${
                      tab === t.id
                        ? 'border-[#22D3EE] text-[#22D3EE] bg-[#0E192B]'
                        : 'border-transparent text-[#94A8C4] hover:text-[#E6EEF8]'
                    }`}
                  >
                    {t.label}
                  </button>
                ))}
              </div>

              {tab === 'timeline' && (
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
                  <Panel title="Chronological Evidence Timeline" className="lg:col-span-7">
                    <div className="space-y-2 max-h-[360px] overflow-y-auto">
                      {detail.timeline.map((l) => (
                        <div key={l.id} className="p-2.5 bg-[#09111E] border-l-2 border-l-[#22D3EE] border border-[#1B2D47]">
                          <div className="flex justify-between text-[10px] font-mono text-[#5F7492]">
                            <span>{l.agent_name || 'ANALYST'} · {l.entry_type.toUpperCase()}</span>
                            <span>{formatUtc(l.event_timestamp)}</span>
                          </div>
                          <div className="text-[12px] font-medium text-[#E6EEF8] mt-0.5">{l.title}</div>
                          <div className="text-[11px] text-[#94A8C4] mt-0.5">{l.details}</div>
                        </div>
                      ))}
                    </div>
                  </Panel>

                  <Panel title="Record Analyst Investigation Note" className="lg:col-span-5">
                    {canAct ? (
                      <form onSubmit={handleAddNote} className="space-y-2.5 text-[12px]">
                        <input
                          value={noteTitle}
                          onChange={(e) => setNoteTitle(e.target.value)}
                          placeholder="Note title"
                          className="soc-input w-full px-2.5 py-1.5"
                          required
                        />
                        <textarea
                          rows={5}
                          value={noteDetails}
                          onChange={(e) => setNoteDetails(e.target.value)}
                          placeholder="Document evidence observations, containment checks..."
                          className="soc-input w-full px-2.5 py-1.5 font-mono text-[11px]"
                          required
                        />
                        <button type="submit" className="w-full py-1.5 bg-[#2563EB] text-white font-mono text-[11px] uppercase rounded-[2px] inline-flex items-center justify-center gap-1">
                          <Plus className="w-3.5 h-3.5" /> Append to Timeline
                        </button>
                      </form>
                    ) : (
                      <div className="text-[11px] font-mono text-[#5F7492]">Viewer role is read-only.</div>
                    )}
                  </Panel>
                </div>
              )}

              {tab === 'findings' && (
                <Panel title="Specialist Agent Findings & Evidence">
                  <div className="space-y-2">
                    {detail.findings.map((f) => (
                      <div key={f.id} className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-[11px] text-[#22D3EE]">{f.agent_name}</span>
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[10px] text-[#94A8C4]">
                              conf {Math.round(f.confidence * 100)}%
                            </span>
                            <SeverityBadge severity={f.severity} />
                          </div>
                        </div>
                        <div className="font-medium text-[12px] text-[#E6EEF8] mt-1">{f.title}</div>
                        <div className="text-[11px] text-[#94A8C4] mt-0.5">{f.summary}</div>
                      </div>
                    ))}
                  </div>
                </Panel>
              )}

              {tab === 'assistant' && (
                <div className="h-[460px]">
                  <SecurityAssistantConsole compact defaultIncidentCode={selectedCode} />
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
