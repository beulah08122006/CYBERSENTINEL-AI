import React, { useEffect, useState } from 'react'
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Play } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { useSocSocket } from '../contexts/SocSocketContext'
import { Panel, SeverityBadge, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

const DAG_POSITIONS = {
  central_orchestrator: { x: 40, y: 120 },
  detection_agent: { x: 260, y: 120 },
  phishing_agent: { x: 490, y: 40 },
  threat_intel_agent: { x: 490, y: 200 },
  investigation_agent: { x: 730, y: 120 },
  risk_assessment_agent: { x: 960, y: 120 },
  response_agent: { x: 1180, y: 120 },
}

export default function AgentCommandCenterPage() {
  const { canAct } = useAuth()
  const { lastEvent, pollTick } = useSocSocket()
  const [agents, setAgents] = useState([])
  const [selected, setSelected] = useState(null)
  const [triggerType, setTriggerType] = useState('phishing')
  const [incidentCode, setIncidentCode] = useState('INC-001')
  const [running, setRunning] = useState(false)
  const [lastRun, setLastRun] = useState(null)

  const loadAgents = async () => {
    const res = await api.get('/api/agents')
    const list = res.data.agents || []
    setAgents(list)
    if (!selected && list.length) setSelected(list[0])
    else if (selected) {
      const updated = list.find((a) => a.agent_name === selected.agent_name)
      if (updated) setSelected(updated)
    }
  }

  useEffect(() => {
    loadAgents()
  }, [lastEvent, pollTick])

  const handleRunOrchestrator = async () => {
    setRunning(true)
    try {
      const res = await api.post('/api/agents/execute', {
        trigger_type: triggerType,
        incident_code: incidentCode || null,
      })
      setLastRun(res.data)
      await loadAgents()
    } finally {
      setRunning(false)
    }
  }

  const nodes = agents.map((ag) => ({
    id: ag.agent_name,
    position: DAG_POSITIONS[ag.agent_name] || { x: 100, y: 100 },
    data: {
      label: (
        <div className="text-left">
          <div className="text-[11px] font-mono font-bold text-[#22D3EE]">{ag.agent_role}</div>
          <div className="text-[10px] font-mono text-[#94A8C4]">
            {ag.status.toUpperCase()} · {ag.duration_ms}ms
          </div>
        </div>
      ),
    },
    style: {
      background: selected?.agent_name === ag.agent_name ? '#132238' : '#0E192B',
      color: '#E6EEF8',
      border: selected?.agent_name === ag.agent_name ? '1px solid #22D3EE' : '1px solid #1B2D47',
      borderRadius: '3px',
      width: 185,
      padding: '8px',
    },
  }))

  const edges = [
    { id: 'e1', source: 'central_orchestrator', target: 'detection_agent' },
    { id: 'e2', source: 'detection_agent', target: 'phishing_agent', label: 'if email' },
    { id: 'e3', source: 'detection_agent', target: 'threat_intel_agent', label: 'parallel' },
    { id: 'e4', source: 'phishing_agent', target: 'investigation_agent' },
    { id: 'e5', source: 'threat_intel_agent', target: 'investigation_agent' },
    { id: 'e6', source: 'investigation_agent', target: 'risk_assessment_agent' },
    { id: 'e7', source: 'risk_assessment_agent', target: 'response_agent' },
  ].map((e) => ({
    ...e,
    animated: true,
    style: { stroke: '#3B82F6', strokeWidth: 1.5 },
    labelStyle: { fill: '#94A8C4', fontSize: 10, fontFamily: 'IBM Plex Mono' },
    markerEnd: { type: MarkerType.ArrowClosed, color: '#3B82F6' },
  }))

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">AI Agent Command Center</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            LANGGRAPH STATEGRAPH ORCHESTRATION · 7 SPECIALIZED AUTONOMOUS AGENTS
          </p>
        </div>

        {canAct && (
          <div className="flex items-center gap-2">
            <select
              value={triggerType}
              onChange={(e) => setTriggerType(e.target.value)}
              className="soc-input px-2 py-1 text-[11px] font-mono"
            >
              <option value="phishing">Phishing Pipeline</option>
              <option value="intrusion">Intrusion Pipeline</option>
              <option value="malware">Malware Pipeline</option>
              <option value="general">General Correlation</option>
            </select>
            <input
              value={incidentCode}
              onChange={(e) => setIncidentCode(e.target.value)}
              placeholder="Incident (e.g. INC-001)"
              className="soc-input px-2 py-1 text-[11px] font-mono w-32"
            />
            <button
              onClick={handleRunOrchestrator}
              disabled={running}
              className="inline-flex items-center gap-1.5 px-3 py-1 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-[11px] font-mono uppercase rounded-[2px]"
            >
              <Play className="w-3 h-3" /> {running ? 'Executing...' : 'Dispatch Workflow'}
            </button>
          </div>
        )}
      </div>

      {lastRun && (
        <div className="p-2.5 bg-[#10B981]/10 border border-[#10B981]/40 text-[12px] font-mono text-[#34D399]">
          Workflow {lastRun.workflow_run_id} completed ({lastRun.agent_traces?.length} agent steps persisted to MySQL).
        </div>
      )}

      <Panel title="LangGraph Multi-Agent Workflow Topology" subtitle="Click any node to inspect execution telemetry">
        <div className="h-[310px] bg-[#070D18] border border-[#1B2D47]">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            fitView
            onNodeClick={(_, node) => {
              const found = agents.find((a) => a.agent_name === node.id)
              if (found) setSelected(found)
            }}
          >
            <Background color="#1B2D47" gap={20} />
            <Controls />
          </ReactFlow>
        </div>
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="Agent Roster & Execution Status" className="lg:col-span-7">
          <table className="w-full text-[12px]">
            <thead>
              <tr className="text-left text-[10px] font-mono uppercase text-[#5F7492] border-b border-[#1B2D47]">
                <th className="pb-1.5">Agent</th>
                <th className="pb-1.5">Status</th>
                <th className="pb-1.5">Assigned Task</th>
                <th className="pb-1.5 text-right">Duration</th>
                <th className="pb-1.5 text-right">Runs</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B2D47]/50">
              {agents.map((ag) => (
                <tr
                  key={ag.agent_name}
                  onClick={() => setSelected(ag)}
                  className={`cursor-pointer ${
                    selected?.agent_name === ag.agent_name ? 'bg-[#132238]' : 'hover:bg-[#132238]/40'
                  }`}
                >
                  <td className="py-2 font-mono text-[#22D3EE]">{ag.agent_role}</td>
                  <td className="py-2"><StatusBadge status={ag.status} /></td>
                  <td className="py-2 pr-2 truncate max-w-[230px]">{ag.assigned_task}</td>
                  <td className="py-2 text-right font-mono tabular-nums">{ag.duration_ms}ms</td>
                  <td className="py-2 text-right font-mono tabular-nums">{ag.total_runs}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>

        <Panel title={selected ? `Agent Inspector: ${selected.agent_role}` : 'Select an Agent'} className="lg:col-span-5">
          {selected && (
            <div className="space-y-3 text-[12px]">
              <p className="text-[#94A8C4]">{selected.description}</p>
              <div className="grid grid-cols-2 gap-2 p-2 bg-[#09111E] border border-[#1B2D47] font-mono text-[11px]">
                <div>Progress: {selected.progress_pct}%</div>
                <div>Last Run: {formatUtc(selected.last_activity)}</div>
                <div>Upstream: {selected.upstream.join(', ') || 'Entry'}</div>
                <div>Downstream: {selected.downstream.join(', ') || 'Exit'}</div>
              </div>

              <div>
                <div className="text-[10px] font-mono uppercase text-[#5F7492] mb-1">Recent Findings</div>
                <div className="space-y-1.5">
                  {selected.findings.length === 0 ? (
                    <div className="text-[11px] text-[#5F7492]">No persisted findings yet.</div>
                  ) : (
                    selected.findings.map((f) => (
                      <div key={f.id} className="p-2 bg-[#09111E] border border-[#1B2D47]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-[#E6EEF8]">{f.title}</span>
                          <SeverityBadge severity={f.severity} />
                        </div>
                        <p className="mt-1 text-[11px] text-[#94A8C4]">{f.summary}</p>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {selected.errors.length > 0 && (
                <div>
                  <div className="text-[10px] font-mono uppercase text-[#EF4444] mb-1">Errors</div>
                  {selected.errors.map((err, i) => (
                    <div key={i} className="text-[11px] font-mono text-[#F87171]">{err}</div>
                  ))}
                </div>
              )}
            </div>
          )}
        </Panel>
      </div>
    </div>
  )
}
