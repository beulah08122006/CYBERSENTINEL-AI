import React, { useEffect, useState } from 'react'
import { CheckCircle2, Search, ShieldCheck, XCircle } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { useSocSocket } from '../contexts/SocSocketContext'
import { Panel, SeverityBadge, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

export default function IncidentResponseCenterPage() {
  const { canAct } = useAuth()
  const { lastEvent, pollTick } = useSocSocket()
  const [responses, setResponses] = useState([])
  const [incidents, setIncidents] = useState([])
  const [selected, setSelected] = useState(null)
  const [notes, setNotes] = useState('')
  const [statusFilter, setStatusFilter] = useState('')

  const loadAll = async () => {
    const [rRes, iRes] = await Promise.all([
      api.get('/api/responses', { params: statusFilter ? { status: statusFilter } : {} }),
      api.get('/api/incidents'),
    ])
    const list = rRes.data.responses || []
    setResponses(list)
    setIncidents(iRes.data.incidents || [])
    if (!selected && list.length) setSelected(list[0])
    else if (selected) {
      const upd = list.find((x) => x.action_code === selected.action_code)
      if (upd) setSelected(upd)
    }
  }

  useEffect(() => {
    loadAll()
  }, [statusFilter, lastEvent, pollTick])

  const decideAction = async (actionCode, decision) => {
    await api.post(`/api/responses/${actionCode}/${decision}`, { notes })
    setNotes('')
    loadAll()
  }

  const updateIncidentState = async (incidentCode, status) => {
    await api.patch(`/api/incidents/${incidentCode}/status`, { status })
    loadAll()
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Incident Response Center</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            HUMAN-CONTROLLED CONTAINMENT GATE · SENSITIVE ACTIONS REQUIRE AUTHORIZED ANALYST APPROVAL
          </p>
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="soc-input px-2.5 py-1 text-[11px] font-mono"
        >
          <option value="">All Actions</option>
          <option value="pending_approval">Pending Approval</option>
          <option value="approved">Approved</option>
          <option value="rejected">Rejected</option>
          <option value="needs_investigation">Needs Investigation</option>
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="Human-Gated Response Queue" className="lg:col-span-6">
          <div className="space-y-2">
            {responses.map((r) => (
              <div
                key={r.action_code}
                onClick={() => setSelected(r)}
                className={`p-2.5 border cursor-pointer rounded-[2px] ${
                  selected?.action_code === r.action_code
                    ? 'bg-[#132238] border-[#22D3EE]'
                    : 'bg-[#09111E] border-[#1B2D47] hover:bg-[#132238]/50'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] text-[#22D3EE]">
                    {r.action_code} · {r.incident_code}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <SeverityBadge severity={r.risk_impact} />
                    <StatusBadge status={r.status} />
                  </div>
                </div>
                <div className="mt-1 text-[12px] font-medium text-[#E6EEF8]">{r.title}</div>
                <div className="mt-0.5 font-mono text-[11px] text-[#94A8C4]">Target: {r.target_resource}</div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title={selected ? `Approval Decision: ${selected.action_code}` : 'Select Action'} className="lg:col-span-6">
          {selected && (
            <div className="space-y-3 text-[12px]">
              <div className="p-2.5 bg-[#09111E] border border-[#1B2D47] space-y-1">
                <div className="text-[10px] font-mono uppercase text-[#5F7492]">Containment Plan</div>
                <div className="font-medium text-[#E6EEF8]">{selected.title}</div>
                <div className="text-[#94A8C4]">{selected.description}</div>
                <div className="pt-1 text-[11px] font-mono text-[#22D3EE]">
                  Justification: {selected.recommendation_reason}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 font-mono text-[11px]">
                <div className="p-2 bg-[#09111E] border border-[#1B2D47]">
                  Requested By: {selected.requested_by_agent}
                </div>
                <div className="p-2 bg-[#09111E] border border-[#1B2D47]">
                  Reviewed By: {selected.reviewed_by || 'Pending'}
                </div>
              </div>

              {selected.review_notes && (
                <div className="p-2 bg-[#09111E] border border-[#1B2D47] text-[11px] font-mono text-[#94A8C4]">
                  Review Notes ({formatUtc(selected.reviewed_at)}): {selected.review_notes}
                </div>
              )}

              {canAct ? (
                <div className="space-y-2 pt-2 border-t border-[#1B2D47]">
                  <textarea
                    rows={2}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Optional justification / audit notes for approval or rejection..."
                    className="soc-input w-full px-2.5 py-1.5 font-mono text-[11px]"
                  />
                  <div className="grid grid-cols-3 gap-2">
                    <button
                      onClick={() => decideAction(selected.action_code, 'approve')}
                      className="py-1.5 bg-[#10B981]/20 hover:bg-[#10B981]/30 border border-[#10B981]/50 text-[#34D399] font-mono text-[11px] uppercase rounded-[2px] inline-flex items-center justify-center gap-1"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                    </button>
                    <button
                      onClick={() => decideAction(selected.action_code, 'reject')}
                      className="py-1.5 bg-[#EF4444]/20 hover:bg-[#EF4444]/30 border border-[#EF4444]/50 text-[#F87171] font-mono text-[11px] uppercase rounded-[2px] inline-flex items-center justify-center gap-1"
                    >
                      <XCircle className="w-3.5 h-3.5" /> Reject
                    </button>
                    <button
                      onClick={() => decideAction(selected.action_code, 'investigate')}
                      className="py-1.5 bg-[#3B82F6]/20 hover:bg-[#3B82F6]/30 border border-[#3B82F6]/50 text-[#60A5FA] font-mono text-[11px] uppercase rounded-[2px] inline-flex items-center justify-center gap-1"
                    >
                      <Search className="w-3.5 h-3.5" /> More Info
                    </button>
                  </div>
                </div>
              ) : (
                <div className="text-[11px] font-mono text-[#5F7492]">
                  Only Analyst or Admin roles may approve or reject containment actions.
                </div>
              )}
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Incident Lifecycle Control (Resolution & Reopening)">
        <div className="overflow-x-auto">
          <table className="w-full text-[12px]">
            <thead>
              <tr className="text-left text-[10px] font-mono uppercase text-[#5F7492] border-b border-[#1B2D47]">
                <th className="pb-1.5">Code</th>
                <th className="pb-1.5">Title</th>
                <th className="pb-1.5">Severity</th>
                <th className="pb-1.5">Status</th>
                <th className="pb-1.5 text-right">Lifecycle Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B2D47]/50">
              {incidents.map((inc) => (
                <tr key={inc.incident_code}>
                  <td className="py-1.5 font-mono text-[#22D3EE]">{inc.incident_code}</td>
                  <td className="py-1.5">{inc.title}</td>
                  <td className="py-1.5"><SeverityBadge severity={inc.severity} /></td>
                  <td className="py-1.5"><StatusBadge status={inc.status} /></td>
                  <td className="py-1.5 text-right space-x-1.5">
                    {canAct && (
                      <>
                        <button
                          onClick={() => updateIncidentState(inc.incident_code, 'contained')}
                          className="px-2 py-0.5 text-[10px] font-mono bg-[#132238] border border-[#1B2D47] text-[#FBBF24] rounded-[2px]"
                        >
                          Contain
                        </button>
                        <button
                          onClick={() => updateIncidentState(inc.incident_code, 'resolved')}
                          className="px-2 py-0.5 text-[10px] font-mono bg-[#10B981]/15 border border-[#10B981]/40 text-[#34D399] rounded-[2px]"
                        >
                          Resolve
                        </button>
                        {inc.status === 'resolved' && (
                          <button
                            onClick={() => updateIncidentState(inc.incident_code, 'reopened')}
                            className="px-2 py-0.5 text-[10px] font-mono bg-[#F97316]/15 border border-[#F97316]/40 text-[#FB923C] rounded-[2px]"
                          >
                            Reopen
                          </button>
                        )}
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  )
}
