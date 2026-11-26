import React, { createContext, useContext, useEffect, useState } from 'react'
import api from '../services/api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    try {
      const raw = localStorage.getItem('cs_user')
      return raw ? JSON.parse(raw) : null
    } catch {
      return null
    }
  })
  const [loading, setLoading] = useState(Boolean(localStorage.getItem('cs_token')))

  useEffect(() => {
    const token = localStorage.getItem('cs_token')
    if (!token) {
      setLoading(false)
      return
    }
    api
      .get('/api/auth/me')
      .then((res) => {
        setUser(res.data)
        localStorage.setItem('cs_user', JSON.stringify(res.data))
      })
      .catch(() => {
        localStorage.removeItem('cs_token')
        localStorage.removeItem('cs_user')
        setUser(null)
      })
      .finally(() => setLoading(false))
  }, [])

  const login = async (username, password) => {
    const res = await api.post('/api/auth/login', { username, password })
    localStorage.setItem('cs_token', res.data.access_token)
    localStorage.setItem('cs_user', JSON.stringify(res.data.user))
    setUser(res.data.user)
    return res.data.user
  }

  const logout = async () => {
    try {
      await api.post('/api/auth/logout')
    } catch {
      // ignore
    }
    localStorage.removeItem('cs_token')
    localStorage.removeItem('cs_user')
    setUser(null)
  }

  const canAct = user && (user.role === 'admin' || user.role === 'analyst')
  const isAdmin = user && user.role === 'admin'

  return (
    <AuthContext.Provider value={{ user, loading, login, logout, canAct, isAdmin }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  return useContext(AuthContext)
}
