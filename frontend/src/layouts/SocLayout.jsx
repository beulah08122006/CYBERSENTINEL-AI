import React, { useEffect, useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bot,
  Cpu,
  Database,
  FileSearch,
  FileWarning,
  GitBranch,
  Globe,
  HardDrive,
  LayoutDashboard,
  LogOut,
  MailWarning,
  MessageSquareCode,
  Network,
  Radar,
  ScrollText,
  ServerCog,
  Settings,
  Shield,
  ShieldCheck,
  UserCheck,
  X,
} from 'lucide-react'
import { useAuth } from '../contexts/AuthContext'
import { useSocSocket } from '../contexts/SocSocketContext'
import api from '../services/api'
import SecurityAssistantConsole from '../chatbot/SecurityAssistantConsole'

const NAV_GROUPS = [
  {
    label: 'Command & Telemetry',
    items: [
      { to: '/', label: 'Security Command Center', icon: LayoutDashboard },
      { to: '/agents', label: 'AI Agent Command Center', icon: Cpu },
      { to: '/alerts', label: 'Security Alert Center', icon: AlertTriangle },
      { to: '/assistant', label: 'Security Assistant', icon: MessageSquareCode },
    ],
  },
  {
    label: 'Detection Labs',
    items: [
      { to: '/phishing', label: 'Phishing Detection Lab', icon: MailWarning },
      { to: '/intrusion', label: 'Intrusion Detection Center', icon: UserCheck },
      { to: '/malware', label: 'Malware Analysis Lab', icon: FileWarning },
      { to: '/intelligence', label: 'Threat Intelligence Hub', icon: Globe },
    ],
  },
  {
    label: 'Investigation & Response',
    items: [
      { to: '/investigations', label: 'Investigation Workspace', icon: FileSearch },
      { to: '/attack-chain', label: 'Attack Chain & IOC Graph', icon: GitBranch },
      { to: '/hunting', label: 'Threat Hunting & Vulns', icon: Radar },
      { to: '/responses', label: 'Incident Response Center', icon: ShieldCheck },
      { to: '/network', label: 'Network Security Map', icon: Network },
    ],
  },
  {
    label: 'Platform & Governance',
    items: [
      { to: '/datasets-models', label: 'Datasets & ML Registry', icon: Database },
      { to: '/providers', label: 'Provider Health & Feeds', icon: ServerCog },
      { to: '/analytics', label: 'Analytics & Reports', icon: BarChart3 },
      { to: '/assets', label: 'Asset Protection Center', icon: HardDrive },
      { to: '/audit', label: 'Audit & Activity Logs', icon: ScrollText },
      { to: '/admin', label: 'Administration & Settings', icon: Settings },
    ],
  },
]

export default function SocLayout() {
  const { user, logout } = useAuth()
  const { connected, connectionMode, lastEvent, pollTick } = useSocSocket()
  const navigate = useNavigate()
  const [pendingCount, setPendingCount] = useState(0)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [quickInc, setQuickInc] = useState('')

  useEffect(() => {
    api
      .get('/api/responses/pending')
      .then((res) => setPendingCount((res.data.responses || []).length))
      .catch(() => {})
  }, [lastEvent, pollTick])

  const handleQuickJump = (e) => {
    e.preventDefault()
    if (!quickInc.trim()) return
    navigate(`/investigations?incident=${encodeURIComponent(quickInc.trim().toUpperCase())}`)
    setQuickInc('')
  }

  return (
    <div className="min-h-screen bg-[#070D18] text-[#E6EEF8] flex">
      {/* Persistent Left SOC Navigation Rail */}
      <aside className="w-[244px] shrink-0 bg-[#0A1220] border-r border-[#1B2D47] flex flex-col">
        <div className="h-12 px-3.5 border-b border-[#1B2D47] flex items-center gap-2.5">
          <div className="w-7 h-7 bg-[#132238] border border-[#22D3EE]/40 flex items-center justify-center rounded-[2px]">
            <Shield className="w-4 h-4 text-[#22D3EE]" />
          </div>
          <div className="leading-tight">
            <div className="text-[12px] font-bold tracking-wider text-[#E6EEF8]">CYBERSENTINEL</div>
            <div className="text-[9px] font-mono uppercase tracking-widest text-[#22D3EE]">
              SOC PLATFORM v1.0
            </div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto py-3 px-2 space-y-4">
          {NAV_GROUPS.map((grp) => (
            <div key={grp.label}>
              <div className="px-2 mb-1.5 text-[10px] font-mono uppercase tracking-wider text-[#5F7492]">
                {grp.label}
              </div>
              <div className="space-y-0.5">
                {grp.items.map((item) => {
                  const Icon = item.icon
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/'}
                      className={({ isActive }) =>
                        `flex items-center gap-2.5 px-2.5 py-1.5 text-[12px] rounded-[2px] border transition-colors ${
                          isActive
                            ? 'bg-[#132238] border-[#2B4C78] text-[#22D3EE] font-medium'
                            : 'border-transparent text-[#94A8C4] hover:text-[#E6EEF8] hover:bg-[#0E192B]'
                        }`
                      }
                    >
                      <Icon className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </NavLink>
                  )
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-2.5 border-t border-[#1B2D47] bg-[#080F1B]">
          <div className="flex items-center justify-between text-[11px]">
            <div className="min-w-0">
              <div className="font-medium text-[#E6EEF8] truncate">{user?.username}</div>
              <div className="text-[10px] font-mono uppercase text-[#22D3EE]">{user?.role}</div>
            </div>
            <button
              onClick={logout}
              title="Sign Out"
              className="p-1.5 text-[#94A8C4] hover:text-[#EF4444] border border-[#1B2D47] rounded-[2px]"
            >
              <LogOut className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main SOC Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Compact Top Command Bar */}
        <header className="h-12 bg-[#0A1220] border-b border-[#1B2D47] px-4 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-3">
            <span
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[10px] font-mono uppercase border rounded-[2px] ${
                connected
                  ? 'border-[#10B981]/40 bg-[#10B981]/10 text-[#34D399]'
                  : 'border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FBBF24]'
              }`}
              title={`Realtime Channel: ${connectionMode}`}
            >
              <Activity className="w-3 h-3" />
              {connected ? 'WS LIVE' : 'POLLING SYNC'}
            </span>
            <span className="px-2 py-0.5 text-[10px] font-mono uppercase border border-[#F59E0B]/40 bg-[#F59E0B]/10 text-[#FBBF24] rounded-[2px]">
              DEMO MODE ACTIVE
            </span>
            <NavLink
              to="/responses"
              className="px-2 py-0.5 text-[10px] font-mono uppercase border border-[#EF4444]/40 bg-[#EF4444]/10 text-[#F87171] rounded-[2px] hover:bg-[#EF4444]/20"
            >
              {pendingCount} PENDING APPROVALS
            </NavLink>
          </div>

          <div className="flex items-center gap-2.5">
            <form onSubmit={handleQuickJump} className="hidden md:block">
              <input
                value={quickInc}
                onChange={(e) => setQuickInc(e.target.value)}
                placeholder="Jump Incident (e.g. INC-001)"
                className="soc-input px-2.5 py-1 text-[11px] font-mono w-48"
              />
            </form>
            <button
              onClick={() => setDrawerOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono uppercase bg-[#132238] hover:bg-[#1B2D47] border border-[#2B4C78] text-[#22D3EE] rounded-[2px]"
            >
              <Bot className="w-3.5 h-3.5" />
              {drawerOpen ? 'Close Assistant' : 'SOC Assistant'}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 overflow-y-auto">
          <Outlet />
        </main>
      </div>

      {/* Contextual Assistant Slide-Over Drawer */}
      {drawerOpen && (
        <div className="w-[460px] shrink-0 border-l border-[#1B2D47] bg-[#0A1220] flex flex-col h-screen sticky top-0">
          <div className="h-12 px-3.5 border-b border-[#1B2D47] flex items-center justify-between">
            <span className="text-[11px] font-mono uppercase tracking-wider text-[#22D3EE]">
              Contextual Security Assistant
            </span>
            <button
              onClick={() => setDrawerOpen(false)}
              className="text-[#94A8C4] hover:text-[#E6EEF8]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="flex-1 p-2.5 overflow-hidden">
            <SecurityAssistantConsole compact />
          </div>
        </div>
      )}
    </div>
  )
}
