import React, { useEffect, useState } from 'react'
import { Search } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { Panel, SeverityBadge, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

export default function SecurityAlertCenterPage() {
  const { canAct } = useAuth()
  const [alerts, setAlerts] = useState([])
  const [selected, setSelected] = useState(null)
  const [filters, setFilters] = useState({ q: '', severity: '', category: '', date_from: '' })

  const loadAlerts = async () => {
    const params = Object.fromEntries(Object.entries(filters).filter(([, v]) => v))
    const res = await api.get('/api/alerts', { params })
    const list = res.data.alerts || []
    setAlerts(list)
    if (!selected && list.length) setSelected(list[0])
  }

  useEffect(() => {
    loadAlerts()
  }, [filters.severity, filters.category, filters.date_from])

  const changeStatus = async (id, status) => {
    await api.patch(`/api/alerts/${id}/status`, { status })
    loadAlerts()
  }

  return (
    <div className="space-y-3">
      <div>
        <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Security Alert Center</h1>
        <p className="text-[11px] font-mono text-[#5F7492]">
          ALERT CLASSIFICATION · MULTI-FACET FILTERING · TRIAGE WORKFLOW
        </p>
      </div>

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
                    <td className="py-1.5 font-mono uppercase text-[11px]">{a.category}</td>
                    <td className="py-1.5 pr-2 truncate max-w-[260px]">{a.title}</td>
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
