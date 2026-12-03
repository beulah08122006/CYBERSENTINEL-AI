import React, { useEffect, useState } from 'react'
import { Play, Plus, Search } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { useSocSocket } from '../contexts/SocSocketContext'
import { Panel, SeverityBadge, SourceProvenanceBadge, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

export default function SecurityAlertCenterPage() {
  const { canAct } = useAuth()
  const { lastEvent, pollTick } = useSocSocket()
  const [alerts, setAlerts] = useState([])
  const [selected, setSelected] = useState(null)
  const [filters, setFilters] = useState({ q: '', severity: '', category: '', date_from: '' })
  const [showIngest, setShowIngest] = useState(false)
  const [ingestForm, setIngestForm] = useState({
    event_type: 'network',
    title: '',
    source_ip: '',
    destination_ip: '10.20.4.15',
    user_identifier: '',
    severity: 'medium',
    source_origin: 'real',
    run_agents: true,
  })
  const [ingestMsg, setIngestMsg] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const loadAlerts = async () => {
    const params = Object.fromEntries(Object.entries(filters).filter(([, v]) => v))
    const res = await api.get('/api/alerts', { params })
    const list = res.data.alerts || []
    setAlerts(list)
    if (!selected && list.length) setSelected(list[0])
    else if (selected) {
      const updated = list.find((a) => a.id === selected.id)
      if (updated) setSelected(updated)
    }
  }

  useEffect(() => {
    loadAlerts()
  }, [filters.severity, filters.category, filters.date_from, lastEvent, pollTick])

  const changeStatus = async (id, status) => {
    await api.patch(`/api/alerts/${id}/status`, { status })
    loadAlerts()
  }

  const handleIngestSubmit = async (e) => {
    e.preventDefault()
    if (!ingestForm.title.trim()) return
    setSubmitting(true)
    setIngestMsg('')
    try {
      const res = await api.post('/api/events/ingest', ingestForm)
      setIngestMsg(
        res.data.duplicate
          ? `Deduplicated existing event ${res.data.event.event_code}`
          : `Ingested ${res.data.event.event_code} (${res.data.event.source_origin.toUpperCase()})`
      )
      setIngestForm({ ...ingestForm, title: '' })
      await loadAlerts()
    } catch (err) {
      setIngestMsg(err?.response?.data?.detail || 'Event ingestion failed')
    } finally {
      setSubmitting(false)
    }
  }

  const handleTestScenario = async (scenario) => {
    setSubmitting(true)
    setIngestMsg('')
    try {
      const res = await api.post('/api/events/test-trigger', { scenario, run_agents: true })
      setIngestMsg(`Triggered TEST event ${res.data.event.event_code} -> ${res.data.workflow?.incident?.incident_code || 'logged'}`)
      await loadAlerts()
    } catch (err) {
      setIngestMsg(err?.response?.data?.detail || 'Test trigger failed')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Security Alert Center</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            REAL-TIME EVENT INGESTION · DEDUPLICATION · PROVENANCE LABELING · TRIAGE WORKFLOW
          </p>
        </div>
        {canAct && (
          <div className="flex items-center gap-2">
            <button
              onClick={() => handleTestScenario('ssh_bruteforce')}
              disabled={submitting}
              className="px-2.5 py-1 bg-[#0E192B] hover:bg-[#132238] border border-[#F59E0B]/40 text-[#FBBF24] text-[11px] font-mono uppercase rounded-[2px] inline-flex items-center gap-1"
            >
              <Play className="w-3 h-3" /> Run Test Event
            </button>
            <button
              onClick={() => setShowIngest((v) => !v)}
              className="px-2.5 py-1 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-[11px] font-mono uppercase rounded-[2px] inline-flex items-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" /> {showIngest ? 'Close Ingest' : 'Ingest Event'}
            </button>
          </div>
        )}
      </div>

      {ingestMsg && (
        <div className="p-2 bg-[#132238] border border-[#22D3EE]/50 text-[11px] font-mono text-[#22D3EE]">
          {ingestMsg}
        </div>
      )}

      {showIngest && canAct && (
        <Panel title="Manual Security Event Submission (Validated & Deduplicated)">
          <form onSubmit={handleIngestSubmit} className="grid grid-cols-1 md:grid-cols-6 gap-2 text-[11px]">
            <select
              value={ingestForm.event_type}
              onChange={(e) => setIngestForm({ ...ingestForm, event_type: e.target.value })}
              className="soc-input px-2 py-1.5 font-mono"
            >
              <option value="network">Network</option>
              <option value="intrusion">Intrusion</option>
              <option value="phishing">Phishing</option>
              <option value="malware">Malware</option>
              <option value="policy">Policy</option>
            </select>
            <input
              value={ingestForm.title}
              onChange={(e) => setIngestForm({ ...ingestForm, title: e.target.value })}
              placeholder="Event title / summary"
              className="soc-input px-2 py-1.5 font-mono md:col-span-2"
              required
            />
            <input
              value={ingestForm.source_ip}
              onChange={(e) => setIngestForm({ ...ingestForm, source_ip: e.target.value })}
              placeholder="Source IP"
              className="soc-input px-2 py-1.5 font-mono"
            />
            <select
              value={ingestForm.severity}
              onChange={(e) => setIngestForm({ ...ingestForm, severity: e.target.value })}
              className="soc-input px-2 py-1.5 font-mono"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <button
              type="submit"
              disabled={submitting}
              className="px-3 py-1.5 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-mono uppercase rounded-[2px]"
            >
              {submitting ? 'Ingesting...' : 'Submit Event'}
            </button>
          </form>
        </Panel>
      )}

      <Panel>
        <div className="flex flex-wrap gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-[#5F7492] absolute left-2.5 top-2" />
            <input
              value={filters.q}
              onChange={(e) => setFilters({ ...filters, q: e.target.value })}
              onKeyDown={(e) => e.key === 'Enter' && loadAlerts()}
              placeholder="Search alert code, IP, user, title..."
              className="soc-input w-full pl-8 pr-2 py-1 text-[12px] font-mono"
            />
          </div>
          <select value={filters.severity} onChange={(e) => setFilters({ ...filters, severity: e.target.value })} className="soc-input px-2 py-1 text-[11px] font-mono">
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select value={filters.category} onChange={(e) => setFilters({ ...filters, category: e.target.value })} className="soc-input px-2 py-1 text-[11px] font-mono">
            <option value="">All Categories</option>
            <option value="phishing">Phishing</option>
            <option value="intrusion">Intrusion</option>
            <option value="malware">Malware</option>
            <option value="network">Network</option>
          </select>
          <input
            type="date"
            value={filters.date_from}
            onChange={(e) => setFilters({ ...filters, date_from: e.target.value })}
            className="soc-input px-2 py-1 text-[11px] font-mono"
          />
          <button onClick={loadAlerts} className="px-3 py-1 bg-[#2563EB] text-white text-[11px] font-mono uppercase rounded-[2px]">
            Filter
          </button>
        </div>
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title={`Alert Queue (${alerts.length})`} className="lg:col-span-8">
          <div className="overflow-x-auto max-h-[460px]">
            <table className="w-full text-[12px]">
              <thead>
                <tr className="text-left text-[10px] font-mono uppercase text-[#5F7492] border-b border-[#1B2D47]">
                  <th className="pb-1.5">Code</th>
                  <th className="pb-1.5">Origin</th>
                  <th className="pb-1.5">Category</th>
                  <th className="pb-1.5">Alert</th>
                  <th className="pb-1.5">Severity</th>
                  <th className="pb-1.5">Status</th>
                  <th className="pb-1.5 text-right">Detected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B2D47]/50">
                {alerts.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => setSelected(a)}
                    className={`cursor-pointer ${selected?.id === a.id ? 'bg-[#132238]' : 'hover:bg-[#132238]/40'}`}
                  >
                    <td className="py-1.5 font-mono text-[#22D3EE]">{a.event_code}</td>
                    <td className="py-1.5"><SourceProvenanceBadge source={a.source_origin || 'demo'} /></td>
                    <td className="py-1.5 font-mono uppercase text-[11px]">{a.category}</td>
                    <td className="py-1.5 pr-2 truncate max-w-[240px]">{a.title}</td>
                    <td className="py-1.5"><SeverityBadge severity={a.severity} /></td>
                    <td className="py-1.5"><StatusBadge status={a.status} /></td>
                    <td className="py-1.5 text-right font-mono text-[10px] text-[#5F7492]">{formatUtc(a.detected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title={selected ? `Alert Details: ${selected.event_code}` : 'Select Alert'} className="lg:col-span-4">
          {selected && (
            <div className="space-y-2.5 text-[12px]">
              <div className="font-medium text-[#E6EEF8]">{selected.title}</div>
              <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px]">
                <div className="p-2 bg-[#09111E] border border-[#1B2D47]">Src: {selected.source_ip || '—'}</div>
                <div className="p-2 bg-[#09111E] border border-[#1B2D47]">User: {selected.user_identifier || '—'}</div>
              </div>
              {canAct && (
                <div className="flex gap-1.5">
                  {['investigating', 'escalated', 'resolved'].map((st) => (
                    <button
                      key={st}
                      onClick={() => changeStatus(selected.id, st)}
                      className="flex-1 py-1 bg-[#132238] hover:bg-[#1B2D47] border border-[#2B4C78] text-[10px] font-mono uppercase text-[#22D3EE] rounded-[2px]"
                    >
                      {st}
                    </button>
                  ))}
                </div>
              )}
              <div>
                <div className="text-[10px] font-mono uppercase text-[#5F7492] mb-1">Telemetry Payload</div>
                <pre className="p-2 bg-[#09111E] border border-[#1B2D47] font-mono text-[10px] text-[#94A8C4] max-h-56 overflow-auto">
                  {JSON.stringify({ raw: selected.raw_payload, ml: selected.ml_prediction }, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  )
}
