import React, { createContext, useContext, useEffect, useRef, useState } from 'react'

const SocSocketContext = createContext({ connected: false, lastEvent: null, events: [] })

export function SocSocketProvider({ children }) {
  const [connected, setConnected] = useState(false)
  const [lastEvent, setLastEvent] = useState(null)
  const [events, setEvents] = useState([])
  const wsRef = useRef(null)

  useEffect(() => {
    let active = true
    let retryTimer = null

    const connect = () => {
      if (!active) return
      const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
      const url = `${proto}://${window.location.host}/ws/soc`
      try {
        const ws = new WebSocket(url)
        wsRef.current = ws
        ws.onopen = () => {
          if (active) setConnected(true)
        }
        ws.onmessage = (evt) => {
          try {
            const parsed = JSON.parse(evt.data)
            if (active && parsed.type !== 'pong') {
              setLastEvent(parsed)
              setEvents((prev) => [parsed, ...prev].slice(0, 25))
            }
          } catch {
            // ignore malformed
          }
        }
        ws.onclose = () => {
          if (active) {
            setConnected(false)
            retryTimer = setTimeout(connect, 4000)
          }
        }
        ws.onerror = () => {
          ws.close()
        }
      } catch {
        retryTimer = setTimeout(connect, 4000)
      }
    }

    connect()
    const ping = setInterval(() => {
      if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
        wsRef.current.send('ping')
      }
    }, 25000)

    return () => {
      active = false
      clearInterval(ping)
      if (retryTimer) clearTimeout(retryTimer)
      if (wsRef.current) wsRef.current.close()
    }
  }, [])

  return (
    <SocSocketContext.Provider value={{ connected, lastEvent, events }}>
      {children}
    </SocSocketContext.Provider>
  )
}

export function useSocSocket() {
  return useContext(SocSocketContext)
}
