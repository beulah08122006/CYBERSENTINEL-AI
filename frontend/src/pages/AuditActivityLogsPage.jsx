import React, { useEffect, useState } from 'react'
import { Download, Search } from 'lucide-react'
import api from '../services/api'
import { Panel, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

export default function AuditActivityLogsPage() {
  const [logs, setLogs] = useState([])
  const [q, setQ] = useState('')
  const [category, setCategory] = useState('')
  const [status, setStatus] = useState('')

  const loadLogs = async () => {
    const res = await api.get('/api/audit-logs', {
      params: {
        ...(q ? { q } : {}),
        ...(category ? { category } : {}),
        ...(status ? { status } : {}),
      },
    })
    setLogs(res.data.logs || [])
  }

  useEffect(() => {
    loadLogs()
  }, [category, status])

  const handleExport = async () => {
    const res = await api.get('/api/audit-logs/export', { responseType: 'blob' })
    const url = URL.createObjectURL(res.data)
    const a = document.createElement('a')
    a.href = url
    a.download = 'cybersentinel_audit_logs.csv'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Audit & Activity Logs</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            IMMUTABLE TRAIL · USER ACTIONS, AGENT EXECUTIONS, APPROVALS & CONFIG CHANGES
          </p>
        </div>
        <button
          onClick={handleExport}
          className="px-3 py-1 bg-[#132238] border border-[#2B4C78] text-[#22D3EE] text-[11px] font-mono uppercase rounded-[2px] inline-flex items-center gap-1.5"
        >
          <Download className="w-3.5 h-3.5" /> Export CSV
        </button>
      </div>

      <Panel>
        <div className="flex flex-wrap gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-[#5F7492] absolute left-2.5 top-2" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadLogs()}
              placeholder="Search actor, action, resource ID..."
              className="soc-input w-full pl-8 pr-2 py-1 text-[12px] font-mono"
            />
          </div>
          <select value={category} onChange={(e) => setCategory(e.target.value)} className="soc-input px-2 py-1 text-[11px] font-mono">
            <option value="">All Categories</option>
            <option value="auth">Authentication</option>
            <option value="agent">Agent Execution</option>
            <option value="ml_analysis">ML Analysis</option>
            <option value="investigation">Investigation</option>
            <option value="response_approval">Response Approval</option>
            <option value="config">Configuration</option>
            <option value="report">Reports</option>
          </select>
          <select value={status} onChange={(e) => setStatus(e.target.value)} className="soc-input px-2 py-1 text-[11px] font-mono">
            <option value="">All Status</option>
            <option value="success">Success</option>
            <option value="failed">Failed</option>
            <option value="denied">Denied</option>
          </select>
          <button onClick={loadLogs} className="px-3 py-1 bg-[#2563EB] text-white text-[11px] font-mono uppercase rounded-[2px]">
            Query
          </button>
        </div>
      </Panel>

      <Panel title={`Audit Entries (${logs.length})`}>
        <div className="overflow-x-auto max-h-[520px]">
          <table className="w-full text-[11px] font-mono">
            <thead>
              <tr className="text-left text-[10px] uppercase text-[#5F7492] border-b border-[#1B2D47]">
                <th className="pb-1.5">Timestamp (UTC)</th>
                <th className="pb-1.5">Actor</th>
                <th className="pb-1.5">Category</th>
                <th className="pb-1.5">Action</th>
                <th className="pb-1.5">Resource</th>
                <th className="pb-1.5">Status</th>
                <th className="pb-1.5">IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B2D47]/50">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-[#132238]/40">
                  <td className="py-1.5 text-[#94A8C4]">{formatUtc(l.created_at)}</td>
                  <td className="py-1.5 text-[#22D3EE]">{l.actor_username} ({l.actor_role})</td>
                  <td className="py-1.5 uppercase">{l.category}</td>
                  <td className="py-1.5 text-[#E6EEF8]">{l.action}</td>
                  <td className="py-1.5 text-[#94A8C4]">{l.resource_type}:{l.resource_id}</td>
                  <td className="py-1.5"><StatusBadge status={l.status} /></td>
                  <td className="py-1.5 text-[#5F7492]">{l.ip_address}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  )
}
