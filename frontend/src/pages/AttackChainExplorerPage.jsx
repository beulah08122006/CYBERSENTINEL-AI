import React, { useEffect, useState } from 'react'
import { Background, Controls, MarkerType, ReactFlow } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Bot } from 'lucide-react'
import api from '../services/api'
import { Panel, SeverityBadge } from '../components/SocPrimitives'

export default function AttackChainExplorerPage() {
  const [incidents, setIncidents] = useState([])
  const [selectedCode, setSelectedCode] = useState('INC-001')
  const [chain, setChain] = useState(null)
  const [graph, setGraph] = useState({ nodes: [], edges: [] })
  const [copilotOut, setCopilotOut] = useState('')

  const loadData = async (code) => {
    const [cRes, gRes] = await Promise.all([
      api.get(`/api/incidents/${code}/attack-chain`),
      api.get('/api/intelligence/graph', { params: { incident_code: code } }),
    ])
    setChain(cRes.data)
    setGraph(gRes.data)
  }

  useEffect(() => {
    api.get('/api/incidents').then((res) => {
      const list = res.data.incidents || []
      setIncidents(list)
      const target = list[0]?.incident_code || 'INC-001'
      setSelectedCode(target)
      loadData(target)
    }).catch(() => {})
  }, [])

  const handleSelect = (code) => {
    setSelectedCode(code)
    setCopilotOut('')
    loadData(code).catch(() => {})
  }

  const runCopilot = async (action) => {
    const res = await api.post('/api/copilot/action', { action, incident_code: selectedCode })
    setCopilotOut(res.data.output)
  }

  const riskChartData = chain?.risk_breakdown
    ? Object.entries(chain.risk_breakdown)
        .filter(([, v]) => typeof v === 'number')
        .map(([k, v]) => ({ factor: k.replaceAll('_', ' '), score: v }))
    : []

  const rfNodes = (graph.nodes || []).map((n) => ({
    id: n.id,
    position: n.position || { x: 100, y: 100 },
    data: {
      label: (
        <div>
          <div className="text-[10px] font-mono uppercase text-[#22D3EE]">{n.kind}</div>
          <div className="text-[11px] font-mono font-semibold text-[#E6EEF8]">{n.label}</div>
          <div className="text-[10px] text-[#94A8C4] truncate">{n.sublabel}</div>
        </div>
      ),
    },
    style: {
      background: '#0E192B',
      border: n.severity === 'critical' ? '1px solid #EF4444' : '1px solid #2B4C78',
      borderRadius: '3px',
      width: 210,
      padding: '8px',
    },
  }))

  const rfEdges = (graph.edges || []).map((e) => ({
    ...e,
    style: { stroke: '#3B82F6', strokeWidth: 1.5 },
    labelStyle: { fill: '#94A8C4', fontSize: 10, fontFamily: 'IBM Plex Mono' },
    markerEnd: { type: MarkerType.ArrowClosed, color: '#3B82F6' },
  }))

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Attack Chain &amp; IOC Relationship Explorer</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            MITRE ATT&amp;CK RECONSTRUCTION · EXPLAINABLE RISK SCORING · UNIFIED IOC-INCIDENT-ASSET GRAPH
          </p>
        </div>
        <select
          value={selectedCode}
          onChange={(e) => handleSelect(e.target.value)}
          className="soc-input px-2.5 py-1 text-[11px] font-mono"
        >
          {incidents.map((inc) => (
            <option key={inc.incident_code} value={inc.incident_code}>
              {inc.incident_code} ({inc.severity.toUpperCase()})
            </option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="Unified IOC, Incident, Asset & Technique Graph" className="lg:col-span-8">
          <div className="h-[360px] bg-[#070D18] border border-[#1B2D47]">
            <ReactFlow nodes={rfNodes} edges={rfEdges} fitView>
              <Background color="#1B2D47" gap={20} />
              <Controls />
            </ReactFlow>
          </div>
        </Panel>

        <div className="lg:col-span-4 space-y-3">
          <Panel title="Explainable Risk Methodology">
            {riskChartData.length > 0 ? (
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={riskChartData} layout="vertical">
                    <XAxis type="number" stroke="#5F7492" tick={{ fontSize: 10 }} />
                    <YAxis type="category" dataKey="factor" stroke="#94A8C4" tick={{ fontSize: 9 }} width={120} />
                    <Tooltip contentStyle={{ backgroundColor: '#0A1220', border: '1px solid #1B2D47', fontSize: '11px' }} />
                    <Bar dataKey="score" fill="#22D3EE" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="text-[11px] font-mono text-[#94A8C4]">
                {chain?.risk_breakdown?.methodology || 'Select an incident to inspect risk components.'}
              </div>
            )}
          </Panel>

          <Panel title="Analyst Copilot">
            <div className="flex flex-wrap gap-1.5 mb-2">
              {[
                ['summarize_incident', 'Summarize'],
                ['investigation_steps', 'Next Steps'],
                ['defensive_recommendations', 'Defenses'],
              ].map(([act, lbl]) => (
                <button
                  key={act}
                  onClick={() => runCopilot(act)}
                  className="px-2 py-1 bg-[#132238] hover:bg-[#1B2D47] border border-[#2B4C78] text-[#22D3EE] text-[10px] font-mono uppercase rounded-[2px] inline-flex items-center gap-1"
                >
                  <Bot className="w-3 h-3" /> {lbl}
                </button>
              ))}
            </div>
            {copilotOut && (
              <pre className="p-2 bg-[#09111E] border border-[#1B2D47] text-[11px] font-mono text-[#E6EEF8] whitespace-pre-wrap">
                {copilotOut}
              </pre>
            )}
          </Panel>
        </div>
      </div>

      {chain && (
        <Panel
          title={`Attack Chain Reconstruction: ${chain.incident_code}`}
          right={<SeverityBadge severity={chain.severity} />}
        >
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px] font-mono">
            <div>
              <div className="text-[10px] uppercase text-[#5F7492] mb-1">Observed MITRE ATT&amp;CK Techniques</div>
              {(chain.observed_techniques || []).length ? (
                <div className="space-y-1">
                  {chain.observed_techniques.map((t) => (
                    <div key={t.technique_id} className="p-2 bg-[#09111E] border border-[#1B2D47]">
                      <span className="text-[#22D3EE] font-bold">{t.technique_id}</span> — {t.name} ({t.tactic})
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-[#94A8C4]">No ATT&amp;CK techniques explicitly mapped yet (re-run agent investigation to map observed vectors).</div>
              )}
            </div>

            <div>
              <div className="text-[10px] uppercase text-[#5F7492] mb-1">Verified Evidence Chain</div>
              <div className="space-y-1">
                {(chain.evidence || []).map((ev, i) => (
                  <div key={i} className="p-2 bg-[#09111E] border border-[#1B2D47]">
                    <span className="text-[#22D3EE]">[{ev.evidence_id || 'EVD'}]</span> {ev.agent}: {ev.title} ({ev.confidence_category})
                  </div>
                ))}
              </div>
            </div>
          </div>
        </Panel>
      )}
    </div>
  )
}
