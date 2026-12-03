import React, { useEffect, useState } from 'react'
import { Background, Controls, ReactFlow } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Plus, Search } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { useSocSocket } from '../contexts/SocSocketContext'
import { Panel, SeverityBadge, SourceProvenanceBadge } from '../components/SocPrimitives'

export default function ThreatIntelligenceHubPage() {
  const { canAct } = useAuth()
  const { lastEvent, pollTick } = useSocSocket()
  const [indicators, setIndicators] = useState([])
  const [q, setQ] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [sourceFilter, setSourceFilter] = useState('')
  const [newIoc, setNewIoc] = useState({
    indicator_value: '',
    indicator_type: 'ip',
    classification: 'Suspicious Host',
    severity: 'high',
    source_type: 'simulated_intel',
    related_incident_code: 'INC-001',
  })

  const load = async () => {
    const res = await api.get('/api/intelligence/indicators', {
      params: {
        ...(q ? { q } : {}),
        ...(typeFilter ? { indicator_type: typeFilter } : {}),
        ...(sourceFilter ? { source_type: sourceFilter } : {}),
      },
    })
    setIndicators(res.data.indicators || [])
  }

  useEffect(() => {
    load()
  }, [typeFilter, sourceFilter, lastEvent, pollTick])

  const handleAdd = async (e) => {
    e.preventDefault()
    if (!newIoc.indicator_value.trim()) return
    await api.post('/api/intelligence/indicators', newIoc)
    setNewIoc({ ...newIoc, indicator_value: '' })
    load()
  }

  const toggleBlock = async (id) => {
    await api.post(`/api/intelligence/indicators/${id}/toggle-block`)
    load()
  }

  // Build dynamic IOC -> Incident relationship graph
  const graphNodes = []
  const graphEdges = []
  const seenIncs = new Set()
  indicators.slice(0, 8).forEach((ioc, idx) => {
    graphNodes.push({
      id: `ioc-${ioc.id}`,
      position: { x: 40 + (idx % 2) * 230, y: 30 + Math.floor(idx / 2) * 85 },
      data: { label: `[${ioc.indicator_type.toUpperCase()}] ${ioc.indicator_value.slice(0, 26)}` },
      style: {
        background: '#0E192B',
        color: '#E6EEF8',
        border: ioc.severity === 'critical' ? '1px solid #EF4444' : '1px solid #2B4C78',
        fontSize: '10px',
        fontFamily: 'IBM Plex Mono',
        width: 210,
      },
    })
    if (ioc.related_incident_code) {
      const incId = `inc-${ioc.related_incident_code}`
      if (!seenIncs.has(incId)) {
        seenIncs.add(incId)
        graphNodes.push({
          id: incId,
          position: { x: 540, y: 60 + seenIncs.size * 90 },
          data: { label: ioc.related_incident_code },
          style: {
            background: '#132238',
            color: '#22D3EE',
            border: '1px solid #22D3EE',
            fontSize: '11px',
            fontFamily: 'IBM Plex Mono',
            width: 110,
          },
        })
      }
      graphEdges.push({
        id: `edge-${ioc.id}`,
        source: `ioc-${ioc.id}`,
        target: incId,
        style: { stroke: '#3B82F6' },
      })
    }
  })

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Threat Intelligence Hub</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            IOC REPOSITORY · PROVENANCE DISTINCTION (SIMULATED INTEL vs INTERNAL TELEMETRY vs VERIFIED EXTERNAL)
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="IOC Database & Search" className="lg:col-span-7">
          <div className="flex flex-wrap gap-2 mb-3">
            <div className="relative flex-1 min-w-[180px]">
              <Search className="w-3.5 h-3.5 text-[#5F7492] absolute left-2.5 top-2" />
              <input
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && load()}
                placeholder="Search IP, domain, URL, SHA-256..."
                className="soc-input w-full pl-8 pr-2 py-1 text-[12px] font-mono"
              />
            </div>
            <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="soc-input px-2 py-1 text-[11px] font-mono">
              <option value="">All Types</option>
              <option value="ip">IP</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="sha256">SHA-256</option>
            </select>
            <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)} className="soc-input px-2 py-1 text-[11px] font-mono">
              <option value="">All Sources</option>
              <option value="simulated_intel">Simulated Intel</option>
              <option value="internal_telemetry">Internal Telemetry</option>
              <option value="verified_external">Verified External</option>
            </select>
            <button onClick={load} className="px-3 py-1 bg-[#132238] border border-[#2B4C78] text-[11px] font-mono text-[#22D3EE] rounded-[2px]">
              Search
            </button>
          </div>

          <div className="overflow-x-auto max-h-[380px]">
            <table className="w-full text-[11px]">
              <thead>
                <tr className="text-left font-mono uppercase text-[10px] text-[#5F7492] border-b border-[#1B2D47]">
                  <th className="pb-1.5">Type</th>
                  <th className="pb-1.5">Indicator</th>
                  <th className="pb-1.5">Classification</th>
                  <th className="pb-1.5">Source</th>
                  <th className="pb-1.5">Severity</th>
                  <th className="pb-1.5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B2D47]/50">
                {indicators.map((ioc) => (
                  <tr key={ioc.id} className="hover:bg-[#132238]/40">
                    <td className="py-1.5 font-mono uppercase text-[#22D3EE]">{ioc.indicator_type}</td>
                    <td className="py-1.5 font-mono max-w-[200px] truncate" title={ioc.indicator_value}>{ioc.indicator_value}</td>
                    <td className="py-1.5">{ioc.classification}</td>
                    <td className="py-1.5"><SourceProvenanceBadge source={ioc.source_type} /></td>
                    <td className="py-1.5"><SeverityBadge severity={ioc.severity} /></td>
                    <td className="py-1.5 text-right">
                      {canAct ? (
                        <button
                          onClick={() => toggleBlock(ioc.id)}
                          className={`px-2 py-0.5 font-mono text-[10px] border rounded-[2px] ${
                            ioc.is_blocked
                              ? 'bg-[#EF4444]/15 border-[#EF4444]/40 text-[#F87171]'
                              : 'bg-[#132238] border-[#1B2D47] text-[#94A8C4]'
                          }`}
                        >
                          {ioc.is_blocked ? 'BLOCKED' : 'MONITOR'}
                        </button>
                      ) : (
                        <span className="font-mono text-[10px]">{ioc.is_blocked ? 'BLOCKED' : 'MONITOR'}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <div className="lg:col-span-5 space-y-3">
          <Panel title="Indicator Relationship Graph">
            <div className="h-[230px] bg-[#070D18] border border-[#1B2D47]">
              <ReactFlow nodes={graphNodes} edges={graphEdges} fitView>
                <Background color="#1B2D47" gap={20} />
                <Controls />
              </ReactFlow>
            </div>
          </Panel>

          {canAct && (
            <Panel title="Add & Classify Threat Indicator">
              <form onSubmit={handleAdd} className="space-y-2 text-[11px]">
                <input
                  value={newIoc.indicator_value}
                  onChange={(e) => setNewIoc({ ...newIoc, indicator_value: e.target.value })}
                  placeholder="IP, domain, URL, or SHA-256"
                  className="soc-input w-full px-2.5 py-1.5 font-mono"
                  required
                />
                <div className="grid grid-cols-3 gap-2">
                  <select value={newIoc.indicator_type} onChange={(e) => setNewIoc({ ...newIoc, indicator_type: e.target.value })} className="soc-input px-2 py-1 font-mono">
                    <option value="ip">IP</option>
                    <option value="domain">Domain</option>
                    <option value="url">URL</option>
                    <option value="sha256">SHA-256</option>
                  </select>
                  <select value={newIoc.severity} onChange={(e) => setNewIoc({ ...newIoc, severity: e.target.value })} className="soc-input px-2 py-1 font-mono">
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                  <select value={newIoc.source_type} onChange={(e) => setNewIoc({ ...newIoc, source_type: e.target.value })} className="soc-input px-2 py-1 font-mono">
                    <option value="simulated_intel">Simulated Intel</option>
                    <option value="internal_telemetry">Internal Telemetry</option>
                    <option value="verified_external">Verified External</option>
                  </select>
                </div>
                <button type="submit" className="w-full py-1.5 bg-[#2563EB] hover:bg-[#1D4ED8] text-white font-mono uppercase rounded-[2px] inline-flex items-center justify-center gap-1">
                  <Plus className="w-3.5 h-3.5" /> Catalog Indicator
                </button>
              </form>
            </Panel>
          )}
        </div>
      </div>
    </div>
  )
}
