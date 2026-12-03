import React, { createContext, useContext, useEffect, useRef, useState } from 'react'
import { useAuth } from './AuthContext'

const SocSocketContext = createContext({
  connected: false,
  connectionMode: 'offline',
  lastEvent: null,
  events: [],
  pollTick: 0,
})

export function SocSocketProvider({ children }) {
  const { user } = useAuth()
  const [connected, setConnected] = useState(false)
  const [lastEvent, setLastEvent] = useState(null)
  const [events, setEvents] = useState([])
  const [pollTick, setPollTick] = useState(0)
  const wsRef = useRef(null)

  useEffect(() => {
    const token = localStorage.getItem('cs_token')
    if (!user || !token) {
      setConnected(false)
      if (wsRef.current) {
        wsRef.current.close()
        wsRef.current = null
      }
      return
    }

    let active = true
    let retryTimer = null
    let backoffMs = 2000

    const connect = () => {
      if (!active) return
      const freshToken = localStorage.getItem('cs_token')
      if (!freshToken) return
      const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
      const url = `${proto}://${window.location.host}/ws/soc?token=${encodeURIComponent(freshToken)}`
      try {
        const ws = new WebSocket(url)
        wsRef.current = ws
        ws.onopen = () => {
          if (active) {
            setConnected(true)
            backoffMs = 2000
          }
        }
        ws.onmessage = (evt) => {
          try {
            const parsed = JSON.parse(evt.data)
            if (active && parsed.type !== 'pong' && parsed.type !== 'heartbeat') {
              setLastEvent(parsed)
              setEvents((prev) => [parsed, ...prev].slice(0, 30))
            }
          } catch {
            // ignore malformed frames
          }
        }
        ws.onclose = (evt) => {
          if (active) {
            setConnected(false)
            // Do not endlessly retry on auth rejection (4401)
            if (evt?.code !== 4401) {
              retryTimer = setTimeout(connect, backoffMs)
              backoffMs = Math.min(15000, backoffMs * 2)
            }
          }
        }
        ws.onerror = () => {
          ws.close()
        }
      } catch {
        retryTimer = setTimeout(connect, backoffMs)
        backoffMs = Math.min(15000, backoffMs * 2)
      }
    }

    connect()
    const ping = setInterval(() => {
      if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
        wsRef.current.send('ping')
      }
    }, 20000)

    // Polling fallback heartbeat when WebSocket is unavailable
    const fallbackPoll = setInterval(() => {
      if (active && (!wsRef.current || wsRef.current.readyState !== WebSocket.OPEN)) {
        setPollTick((t) => t + 1)
      }
    }, 15000)

    return () => {
      active = false
      clearInterval(ping)
      clearInterval(fallbackPoll)
      if (retryTimer) clearTimeout(retryTimer)
      if (wsRef.current) wsRef.current.close()
    }
  }, [user])

  const connectionMode = !user ? 'offline' : connected ? 'ws_live' : 'polling_fallback'

  return (
    <SocSocketContext.Provider value={{ connected, connectionMode, lastEvent, events, pollTick }}>
      {children}
    </SocSocketContext.Provider>
  )
}

export function useSocSocket() {
  return useContext(SocSocketContext)
}
