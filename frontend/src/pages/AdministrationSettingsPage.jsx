import React, { useEffect, useState } from 'react'
import { Plus } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { Panel, StatusBadge } from '../components/SocPrimitives'

export default function AdministrationSettingsPage() {
  const { isAdmin } = useAuth()
  const [health, setHealth] = useState(null)
  const [settingsList, setSettingsList] = useState([])
  const [users, setUsers] = useState([])
  const [evalReport, setEvalReport] = useState(null)
  const [runningEval, setRunningEval] = useState(false)
  const [newUser, setNewUser] = useState({
    username: '',
    email: '',
    full_name: '',
    password: '',
    role_name: 'analyst',
  })
  const [msg, setMsg] = useState('')

  const loadAll = async () => {
    const [hRes, sRes] = await Promise.all([
      api.get('/api/admin/health'),
      api.get('/api/admin/settings'),
    ])
    setHealth(hRes.data)
    setSettingsList(sRes.data.settings || [])
    if (isAdmin) {
      const uRes = await api.get('/api/admin/users')
      setUsers(uRes.data.users || [])
    }
    api.get('/api/admin/evaluations').then((r) => setEvalReport(r.data)).catch(() => {})
  }

  const handleRunEvaluation = async () => {
    setRunningEval(true)
    try {
      const res = await api.post('/api/admin/evaluations/run')
      setEvalReport(res.data)
      setMsg(`Evaluation complete: Intent=${Math.round(res.data.intent_accuracy * 100)}%, Hallucination=${Math.round(res.data.hallucination_rate * 100)}%`)
    } finally {
      setRunningEval(false)
    }
  }

  useEffect(() => {
    loadAll()
  }, [isAdmin])

  const updateSetting = async (key, val) => {
    await api.put(`/api/admin/settings/${key}`, { setting_value: val })
    setMsg(`Updated setting '${key}'`)
    loadAll()
  }

  const handleCreateUser = async (e) => {
    e.preventDefault()
    setMsg('')
    try {
      await api.post('/api/admin/users', newUser)
      setNewUser({ username: '', email: '', full_name: '', password: '', role_name: 'analyst' })
      setMsg('Operator account created')
      loadAll()
    } catch (err) {
      setMsg(err?.response?.data?.detail || 'User creation failed')
    }
  }

  return (
    <div className="space-y-3">
      <div>
        <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Administration & Settings</h1>
        <p className="text-[11px] font-mono text-[#5F7492]">
          RBAC USER MANAGEMENT · AI PROVIDER & DEMO MODE · ML & DATABASE HEALTH
        </p>
      </div>

      {msg && (
        <div className="p-2 bg-[#132238] border border-[#22D3EE]/50 text-[12px] font-mono text-[#22D3EE]">
          {msg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="Platform Health & ML Status" className="lg:col-span-5">
          {health && (
            <div className="space-y-2 text-[12px] font-mono">
              <div className="flex justify-between p-2 bg-[#09111E] border border-[#1B2D47]">
                <span className="text-[#94A8C4]">Backend API</span>
                <span className="text-[#10B981] uppercase">{health.backend}</span>
              </div>
              <div className="flex justify-between p-2 bg-[#09111E] border border-[#1B2D47]">
                <span className="text-[#94A8C4]">MySQL 8 Database</span>
                <span className="text-[#10B981] uppercase">{health.database}</span>
              </div>
              <div className="flex justify-between p-2 bg-[#09111E] border border-[#1B2D47]">
                <span className="text-[#94A8C4]">Gemini API</span>
                <span className={health.gemini_configured ? 'text-[#10B981]' : 'text-[#FBBF24]'}>
                  {health.gemini_configured ? 'CONFIGURED' : 'FALLBACK MODE'}
                </span>
              </div>
              {Object.entries(health.ml_models || {}).map(([name, info]) => (
                <div key={name} className="flex justify-between p-2 bg-[#09111E] border border-[#1B2D47]">
                  <span className="text-[#94A8C4]">{name}</span>
                  <span className={info.available ? 'text-[#10B981]' : 'text-[#EF4444]'}>
                    {info.available ? 'JOBLIB READY' : 'UNAVAILABLE'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </Panel>

        <Panel title="Application Settings & Security Controls" className="lg:col-span-7">
          <div className="space-y-2">
            {settingsList.map((s) => (
              <div key={s.setting_key} className="p-2.5 bg-[#09111E] border border-[#1B2D47] flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-mono text-[12px] text-[#22D3EE]">{s.setting_key}</div>
                  <div className="text-[11px] text-[#94A8C4]">{s.description}</div>
                </div>
                {isAdmin ? (
                  s.value_type === 'bool' ? (
                    <button
                      onClick={() => updateSetting(s.setting_key, s.setting_value === 'true' ? 'false' : 'true')}
                      className={`px-2.5 py-1 text-[11px] font-mono uppercase border rounded-[2px] ${
                        s.setting_value === 'true'
                          ? 'bg-[#10B981]/15 border-[#10B981]/40 text-[#34D399]'
                          : 'bg-[#132238] border-[#1B2D47] text-[#94A8C4]'
                      }`}
                    >
                      {s.setting_value}
                    </button>
                  ) : (
                    <span className="font-mono text-[11px] text-[#E6EEF8]">{s.setting_value}</span>
                  )
                ) : (
                  <span className="font-mono text-[11px] text-[#94A8C4]">{s.setting_value}</span>
                )}
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {isAdmin && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <Panel title="SOC User & Role Directory" className="lg:col-span-7">
            <table className="w-full text-[12px]">
              <thead>
                <tr className="text-left text-[10px] font-mono uppercase text-[#5F7492] border-b border-[#1B2D47]">
                  <th className="pb-1.5">Username</th>
                  <th className="pb-1.5">Full Name</th>
                  <th className="pb-1.5">Role</th>
                  <th className="pb-1.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B2D47]/50">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-1.5 font-mono text-[#22D3EE]">{u.username}</td>
                    <td className="py-1.5">{u.full_name}</td>
                    <td className="py-1.5 font-mono uppercase text-[11px]">{u.role}</td>
                    <td className="py-1.5"><StatusBadge status={u.is_active ? 'healthy' : 'failed'} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Panel>

          <Panel title="Provision New Operator" className="lg:col-span-5">
            <form onSubmit={handleCreateUser} className="space-y-2 text-[12px]">
              <input value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} placeholder="Username" className="soc-input w-full px-2.5 py-1.5 font-mono" required />
              <input value={newUser.email} onChange={(e) => setNewUser({ ...newUser, email: e.target.value })} placeholder="Email" type="email" className="soc-input w-full px-2.5 py-1.5 font-mono" required />
              <input value={newUser.full_name} onChange={(e) => setNewUser({ ...newUser, full_name: e.target.value })} placeholder="Full Name" className="soc-input w-full px-2.5 py-1.5" required />
              <div className="grid grid-cols-2 gap-2">
                <input value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} placeholder="Password (min 8)" type="password" className="soc-input px-2.5 py-1.5 font-mono" required />
                <select value={newUser.role_name} onChange={(e) => setNewUser({ ...newUser, role_name: e.target.value })} className="soc-input px-2 py-1.5 font-mono">
                  <option value="analyst">Analyst</option>
                  <option value="viewer">Viewer</option>
                  <option value="admin">Admin</option>
                </select>
              </div>
              <button type="submit" className="w-full py-1.5 bg-[#2563EB] text-white font-mono text-[11px] uppercase rounded-[2px] inline-flex items-center justify-center gap-1">
                <Plus className="w-3.5 h-3.5" /> Create Operator
              </button>
            </form>
          </Panel>
        </div>
      )}
      <Panel
        title="Chatbot & Platform Accuracy Evaluation Benchmark (20 Labeled Cases)"
        right={
          <button
            onClick={handleRunEvaluation}
            disabled={runningEval}
            className="px-2.5 py-1 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white text-[10px] font-mono uppercase rounded-[2px]"
          >
            {runningEval ? 'Evaluating...' : 'Run 20-Case Evaluation'}
          </button>
        }
      >
        {evalReport?.available ? (
          <div className="grid grid-cols-2 md:grid-cols-5 gap-2 text-[11px] font-mono">
            <div className="p-2 bg-[#09111E] border border-[#1B2D47]">
              Intent Accuracy: <span className="text-[#10B981] font-bold">{(evalReport.intent_accuracy * 100).toFixed(1)}%</span>
            </div>
            <div className="p-2 bg-[#09111E] border border-[#1B2D47]">
              Tool Selection: <span className="text-[#22D3EE] font-bold">{(evalReport.tool_selection_accuracy * 100).toFixed(1)}%</span>
            </div>
            <div className="p-2 bg-[#09111E] border border-[#1B2D47]">
              Factuality Rate: <span className="text-[#10B981] font-bold">{(evalReport.factuality_rate * 100).toFixed(1)}%</span>
            </div>
            <div className="p-2 bg-[#09111E] border border-[#1B2D47]">
              Evidence Attribution: <span className="text-[#22D3EE] font-bold">{(evalReport.evidence_attribution_accuracy * 100).toFixed(1)}%</span>
            </div>
            <div className="p-2 bg-[#09111E] border border-[#1B2D47]">
              Hallucination Rate: <span className={evalReport.hallucination_rate === 0 ? 'text-[#10B981]' : 'text-[#EF4444]'}>{(evalReport.hallucination_rate * 100).toFixed(1)}%</span>
            </div>
          </div>
        ) : (
          <div className="text-[11px] font-mono text-[#94A8C4]">
            Click &ldquo;Run 20-Case Evaluation&rdquo; to benchmark intent routing, tool calling, factuality, and zero-hallucination safety.
          </div>
        )}
      </Panel>
    </div>
  )
}
