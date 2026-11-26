import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Lock, Shield, Terminal } from 'lucide-react'
import { useAuth } from '../contexts/AuthContext'

const DEMO_ACCOUNTS = [
  { label: 'Admin', username: 'admin', password: 'SentinelAdmin!2026' },
  { label: 'Analyst', username: 'analyst', password: 'SentinelAnalyst!2026' },
  { label: 'Viewer', username: 'viewer', password: 'SentinelViewer!2026' },
]

export default function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('analyst')
  const [password, setPassword] = useState('SentinelAnalyst!2026')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await login(username, password)
      navigate('/')
    } catch (err) {
      setError(err?.response?.data?.detail || 'Authentication failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#070D18] flex items-center justify-center p-4">
      <div className="w-full max-w-md soc-panel overflow-hidden">
        <div className="soc-panel-header px-5 py-4 flex items-center gap-3">
          <div className="w-9 h-9 bg-[#132238] border border-[#22D3EE]/40 flex items-center justify-center rounded-[2px]">
            <Shield className="w-5 h-5 text-[#22D3EE]" />
          </div>
          <div>
            <h1 className="text-[15px] font-bold tracking-wider text-[#E6EEF8]">CYBERSENTINEL AI</h1>
            <p className="text-[11px] font-mono text-[#94A8C4]">
              Autonomous Multi-Agent SOC Authentication
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          <div>
            <label className="block text-[11px] font-mono uppercase tracking-wider text-[#94A8C4] mb-1">
              Operator Username
            </label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="soc-input w-full px-3 py-2 text-[13px] font-mono"
              required
            />
          </div>
          <div>
            <label className="block text-[11px] font-mono uppercase tracking-wider text-[#94A8C4] mb-1">
              Access Passphrase
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="soc-input w-full px-3 py-2 text-[13px] font-mono"
              required
            />
          </div>

          {error && (
            <div className="p-2.5 bg-[#EF4444]/10 border border-[#EF4444]/40 text-[#F87171] text-[12px] font-mono">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-[12px] font-mono font-semibold uppercase tracking-wider rounded-[2px] flex items-center justify-center gap-2"
          >
            <Lock className="w-3.5 h-3.5" />
            {loading ? 'Authenticating...' : 'Authenticate Session'}
          </button>

          <div className="pt-3 border-t border-[#1B2D47]">
            <div className="text-[10px] font-mono uppercase tracking-wider text-[#5F7492] mb-2 flex items-center gap-1.5">
              <Terminal className="w-3 h-3" /> Demo Mode RBAC Accounts
            </div>
            <div className="grid grid-cols-3 gap-2">
              {DEMO_ACCOUNTS.map((acc) => (
                <button
                  type="button"
                  key={acc.username}
                  onClick={() => {
                    setUsername(acc.username)
                    setPassword(acc.password)
                  }}
                  className="px-2 py-1.5 bg-[#09111E] hover:bg-[#132238] border border-[#1B2D47] text-[11px] font-mono text-[#94A8C4] hover:text-[#22D3EE] rounded-[2px]"
                >
                  {acc.label}
                </button>
              ))}
            </div>
          </div>
        </form>
      </div>
    </div>
  )
}
