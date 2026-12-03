import React, { useEffect, useState } from 'react'
import { Background, Controls, MarkerType, MiniMap, ReactFlow } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import api from '../services/api'
import { useSocSocket } from '../contexts/SocSocketContext'
import { Panel, SeverityBadge, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

const RISK_BORDER = {
  malicious: '#EF4444',
  compromised: '#EF4444',
  suspicious: '#F59E0B',
  normal: '#10B981',
}

export default function NetworkSecurityMapPage() {
  const { lastEvent, pollTick } = useSocSocket()
  const [topology, setTopology] = useState({ nodes: [], edges: [] })
  const [events, setEvents] = useState([])
  const [selectedNode, setSelectedNode] = useState(null)

  useEffect(() => {
    Promise.all([api.get('/api/network/topology'), api.get('/api/network/events')])
      .then(([tRes, eRes]) => {
        setTopology(tRes.data)
        setEvents(eRes.data.events || [])
        if (!selectedNode && tRes.data.nodes?.length) setSelectedNode(tRes.data.nodes[0])
      })
      .catch(() => {})
  }, [lastEvent, pollTick])

  const rfNodes = topology.nodes.map((n) => ({
    id: n.id,
    position: n.position,
    data: {
      label: (
        <div>
          <div className="text-[11px] font-mono font-bold text-[#E6EEF8]">{n.label}</div>
          <div className="text-[10px] font-mono text-[#94A8C4]">
            {n.ip_address} · {n.risk_level.toUpperCase()}
          </div>
        </div>
      ),
    },
    style: {
      background: '#0E192B',
      border: `1.5px solid ${RISK_BORDER[n.risk_level] || '#2B4C78'}`,
      borderRadius: '3px',
      width: 205,
      padding: '8px',
    },
  }))

  const rfEdges = topology.edges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    animated: e.traffic_status !== 'normal',
    label: `${e.protocol}:${e.port} (${e.traffic_status})`,
    style: {
      stroke: e.traffic_status === 'normal' ? '#3B82F6' : '#EF4444',
      strokeWidth: e.traffic_status === 'normal' ? 1.5 : 2,
    },
    labelStyle: { fill: '#94A8C4', fontSize: 10, fontFamily: 'IBM Plex Mono' },
    markerEnd: {
      type: MarkerType.ArrowClosed,
      color: e.traffic_status === 'normal' ? '#3B82F6' : '#EF4444',
    },
  }))

  return (
    <div className="space-y-3">
      <div>
        <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Network Security Map</h1>
        <p className="text-[11px] font-mono text-[#5F7492]">
          INTERACTIVE TOPOLOGY · SERVERS, ENDPOINTS, EXTERNAL SOURCES & SUSPICIOUS CONNECTIONS
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="Interactive Topology Canvas (Zoom, Pan & Inspect)" className="lg:col-span-8">
          <div className="h-[460px] bg-[#070D18] border border-[#1B2D47]">
            <ReactFlow
              nodes={rfNodes}
              edges={rfEdges}
              fitView
              onNodeClick={(_, node) => {
                const found = topology.nodes.find((n) => n.id === node.id)
                if (found) setSelectedNode(found)
              }}
            >
              <Background color="#1B2D47" gap={20} />
              <Controls />
              <MiniMap nodeColor="#132238" maskColor="rgba(7, 13, 24, 0.7)" />
            </ReactFlow>
          </div>
        </Panel>

        <div className="lg:col-span-4 space-y-3">
          <Panel title={selectedNode ? `Node Inspector: ${selectedNode.node_code}` : 'Select a Node'}>
            {selectedNode && (
              <div className="space-y-2 text-[12px]">
                <div className="font-semibold text-[#E6EEF8]">{selectedNode.label}</div>
                <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px]">
                  <div className="p-2 bg-[#09111E] border border-[#1B2D47]">Type: {selectedNode.node_type}</div>
                  <div className="p-2 bg-[#09111E] border border-[#1B2D47]">IP: {selectedNode.ip_address}</div>
                  <div className="p-2 bg-[#09111E] border border-[#1B2D47] col-span-2">
                    Risk State: <span className="text-[#22D3EE] uppercase">{selectedNode.risk_level}</span>
                  </div>
                </div>
                <pre className="p-2 bg-[#09111E] border border-[#1B2D47] font-mono text-[10px] text-[#94A8C4] overflow-x-auto">
                  {JSON.stringify(selectedNode.metadata, null, 2)}
                </pre>
              </div>
            )}
          </Panel>

          <Panel title="Recent Network Events">
            <div className="space-y-1.5 max-h-[220px] overflow-y-auto">
              {events.slice(0, 8).map((ev) => (
                <div key={ev.id} className="p-2 bg-[#09111E] border border-[#1B2D47] text-[11px]">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[#22D3EE]">{ev.source_ip} → {ev.destination_ip}</span>
                    <SeverityBadge severity={ev.severity} />
                  </div>
                  <div className="text-[#94A8C4] truncate mt-0.5">{ev.title}</div>
                  <div className="text-[10px] font-mono text-[#5F7492] mt-0.5 flex justify-between">
                    <StatusBadge status={ev.status} />
                    <span>{formatUtc(ev.detected_at)}</span>
                  </div>
                </div>
              ))}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  )
}
