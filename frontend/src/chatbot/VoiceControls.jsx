import React, { useEffect, useRef, useState } from 'react'
import { Mic, MicOff, Pause, Play, Square, Volume2, VolumeX } from 'lucide-react'
import api from '../services/api'

const LANGUAGES = [
  { code: 'en-US', label: 'EN-US' },
  { code: 'en-GB', label: 'EN-GB' },
  { code: 'en-IN', label: 'EN-IN' },
]

export default function VoiceControls({
  sessionId,
  onTranscriptReady,
  onSubmitTranscript,
  lastAssistantText,
  isProcessing,
}) {
  const SpeechRec = typeof window !== 'undefined' ? window.SpeechRecognition || window.webkitSpeechRecognition : null
  const sttSupported = Boolean(SpeechRec)
  const ttsSupported = typeof window !== 'undefined' && 'speechSynthesis' in window

  const [voiceMode, setVoiceMode] = useState('push_to_talk') // push_to_talk | conversational
  const [language, setLanguage] = useState('en-US')
  const [voiceState, setVoiceState] = useState('idle') // idle | listening | processing | speaking
  const [transcriptPreview, setTranscriptPreview] = useState('')
  const [micError, setMicError] = useState('')

  // TTS controls
  const [voices, setVoices] = useState([])
  const [selectedVoice, setSelectedVoice] = useState('')
  const [speechRate, setSpeechRate] = useState(1.0)
  const [volume, setVolume] = useState(0.9)
  const [muted, setMuted] = useState(false)
  const [ttsPaused, setTtsPaused] = useState(false)

  const recRef = useRef(null)
  const lastSpokenRef = useRef('')

  useEffect(() => {
    if (!ttsSupported) return
    const loadVoices = () => {
      const list = window.speechSynthesis.getVoices() || []
      setVoices(list)
      if (!selectedVoice && list.length) setSelectedVoice(list[0].name)
    }
    loadVoices()
    window.speechSynthesis.onvoiceschanged = loadVoices
    return () => {
      window.speechSynthesis.cancel()
    }
  }, [ttsSupported])

  useEffect(() => {
    if (isProcessing) {
      setVoiceState('processing')
    } else if (voiceState === 'processing') {
      setVoiceState('idle')
    }
  }, [isProcessing])

  const logVoiceMetadata = (preview = '') => {
    api
      .post('/api/voice/sessions', {
        chat_session_id: sessionId || null,
        mode: voiceMode,
        language,
        stt_provider: sttSupported ? 'web_speech_api' : 'unavailable',
        tts_voice: selectedVoice || 'default',
        speech_rate: speechRate,
        transcript_preview: preview.slice(0, 200),
        consent_acknowledged: true,
      })
      .catch(() => {})
  }

  const startListening = () => {
    setMicError('')
    if (!sttSupported) {
      setMicError('Web Speech Recognition is unsupported in this browser. Use Chrome/Edge or text input.')
      return
    }
    try {
      if (ttsSupported) window.speechSynthesis.cancel()
      const rec = new SpeechRec()
      rec.lang = language
      rec.interimResults = true
      rec.continuous = false
      recRef.current = rec

      rec.onstart = () => setVoiceState('listening')
      rec.onresult = (evt) => {
        let text = ''
        for (let i = 0; i < evt.results.length; i++) {
          text += evt.results[i][0].transcript
        }
        setTranscriptPreview(text)
        onTranscriptReady?.(text)
        if (evt.results[evt.results.length - 1]?.isFinal && text.trim()) {
          logVoiceMetadata(text.trim())
          if (voiceMode === 'conversational') {
            setVoiceState('processing')
            onSubmitTranscript?.(text.trim())
          }
        }
      }
      rec.onerror = (evt) => {
        setMicError(
          evt.error === 'not-allowed'
            ? 'Microphone permission denied. Allow mic access in browser settings.'
            : `Voice capture error: ${evt.error}`
        )
        setVoiceState('idle')
      }
      rec.onend = () => {
        setVoiceState((prev) => (prev === 'listening' ? 'idle' : prev))
      }
      rec.start()
    } catch (err) {
      setMicError(err?.message || 'Unable to start microphone')
      setVoiceState('idle')
    }
  }

  const stopListening = () => {
    try {
      recRef.current?.stop()
    } catch {
      // ignore
    }
    setVoiceState('idle')
  }

  const speakText = (textToSpeak) => {
    if (!ttsSupported || muted || !textToSpeak?.trim()) return
    window.speechSynthesis.cancel()
    const utter = new SpeechSynthesisUtterance(textToSpeak)
    utter.lang = language
    utter.rate = speechRate
    utter.volume = muted ? 0 : volume
    const vObj = voices.find((v) => v.name === selectedVoice)
    if (vObj) utter.voice = vObj
    utter.onstart = () => {
      setVoiceState('speaking')
      setTtsPaused(false)
    }
    utter.onend = () => {
      setVoiceState('idle')
      setTtsPaused(false)
    }
    utter.onerror = () => {
      setVoiceState('idle')
      setTtsPaused(false)
    }
    window.speechSynthesis.speak(utter)
  }

  const stopSpeaking = () => {
    if (!ttsSupported) return
    window.speechSynthesis.cancel()
    setVoiceState('idle')
    setTtsPaused(false)
  }

  const togglePauseSpeech = () => {
    if (!ttsSupported) return
    if (ttsPaused) {
      window.speechSynthesis.resume()
      setTtsPaused(false)
    } else {
      window.speechSynthesis.pause()
      setTtsPaused(true)
    }
  }

  // Auto-speak in conversational mode when a new assistant reply arrives
  useEffect(() => {
    if (
      voiceMode === 'conversational' &&
      lastAssistantText &&
      lastAssistantText !== lastSpokenRef.current &&
      !muted &&
      ttsSupported
    ) {
      lastSpokenRef.current = lastAssistantText
      speakText(lastAssistantText)
    }
  }, [lastAssistantText, voiceMode, muted])

  return (
    <div className="border-t border-[#1B2D47] bg-[#09111E] px-3 py-2 space-y-1.5 text-[11px] font-mono">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="text-[#22D3EE] uppercase font-semibold">Voice Intelligence</span>
          <span
            className={`px-1.5 py-0.5 text-[10px] border rounded-[2px] uppercase ${
              voiceState === 'listening'
                ? 'border-[#EF4444]/50 bg-[#EF4444]/15 text-[#F87171]'
                : voiceState === 'speaking'
                ? 'border-[#10B981]/50 bg-[#10B981]/15 text-[#34D399]'
                : voiceState === 'processing'
                ? 'border-[#F59E0B]/50 bg-[#F59E0B]/15 text-[#FBBF24]'
                : 'border-[#1B2D47] bg-[#0E192B] text-[#94A8C4]'
            }`}
          >
            {voiceState}
          </span>

          <select
            value={voiceMode}
            onChange={(e) => setVoiceMode(e.target.value)}
            className="soc-input px-1.5 py-0.5 text-[10px]"
            aria-label="Voice mode"
          >
            <option value="push_to_talk">Push-to-Talk</option>
            <option value="conversational">Conversational</option>
          </select>

          <select
            value={language}
            onChange={(e) => setLanguage(e.target.value)}
            className="soc-input px-1.5 py-0.5 text-[10px]"
            aria-label="Speech language"
          >
            {LANGUAGES.map((l) => (
              <option key={l.code} value={l.code}>
                {l.label}
              </option>
            ))}
          </select>
        </div>

        <div className="flex items-center gap-1.5">
          {voiceState === 'listening' ? (
            <button
              type="button"
              onClick={stopListening}
              className="px-2 py-1 bg-[#EF4444]/20 border border-[#EF4444]/50 text-[#F87171] rounded-[2px] inline-flex items-center gap-1"
            >
              <MicOff className="w-3 h-3" /> Stop Mic
            </button>
          ) : (
            <button
              type="button"
              onClick={startListening}
              title={sttSupported ? 'Start microphone capture (Push-to-Talk)' : 'Browser speech API unavailable'}
              className="px-2 py-1 bg-[#132238] hover:bg-[#1B2D47] border border-[#2B4C78] text-[#22D3EE] rounded-[2px] inline-flex items-center gap-1"
            >
              <Mic className="w-3 h-3" /> Speak
            </button>
          )}

          {ttsSupported && (
            <>
              <button
                type="button"
                onClick={() => speakText(lastAssistantText)}
                disabled={!lastAssistantText}
                title="Read latest response aloud"
                className="px-2 py-1 bg-[#0E192B] hover:bg-[#132238] disabled:opacity-40 border border-[#1B2D47] text-[#94A8C4] rounded-[2px] inline-flex items-center gap-1"
              >
                <Play className="w-3 h-3" /> Read
              </button>
              {voiceState === 'speaking' && (
                <>
                  <button
                    type="button"
                    onClick={togglePauseSpeech}
                    className="px-1.5 py-1 bg-[#0E192B] border border-[#1B2D47] text-[#FBBF24] rounded-[2px]"
                    title={ttsPaused ? 'Resume' : 'Pause'}
                  >
                    <Pause className="w-3 h-3" />
                  </button>
                  <button
                    type="button"
                    onClick={stopSpeaking}
                    className="px-1.5 py-1 bg-[#EF4444]/15 border border-[#EF4444]/40 text-[#F87171] rounded-[2px]"
                    title="Stop speaking"
                  >
                    <Square className="w-3 h-3" />
                  </button>
                </>
              )}
              <select
                value={speechRate}
                onChange={(e) => setSpeechRate(Number(e.target.value))}
                className="soc-input px-1 py-0.5 text-[10px]"
                aria-label="Speech speed"
              >
                <option value={0.85}>0.85x</option>
                <option value={1.0}>1.0x</option>
                <option value={1.2}>1.2x</option>
                <option value={1.4}>1.4x</option>
              </select>
              <input
                type="range"
                min="0"
                max="1"
                step="0.1"
                value={volume}
                onChange={(e) => setVolume(Number(e.target.value))}
                className="w-12 accent-[#22D3EE]"
                aria-label="Speech volume"
              />
              <button
                type="button"
                onClick={() => {
                  const next = !muted
                  setMuted(next)
                  if (next) stopSpeaking()
                }}
                className="p-1 border border-[#1B2D47] bg-[#0E192B] text-[#94A8C4] rounded-[2px]"
                title={muted ? 'Unmute TTS' : 'Mute TTS'}
              >
                {muted ? <VolumeX className="w-3 h-3 text-[#EF4444]" /> : <Volume2 className="w-3 h-3" />}
              </button>
            </>
          )}
        </div>
      </div>

      {transcriptPreview && (
        <div className="flex items-center justify-between gap-2 px-2 py-1 bg-[#0E192B] border border-[#1B2D47] text-[10px]">
          <span className="text-[#94A8C4] truncate">Transcript: &ldquo;{transcriptPreview}&rdquo;</span>
          <button
            type="button"
            onClick={() => {
              onSubmitTranscript?.(transcriptPreview)
              setTranscriptPreview('')
            }}
            className="text-[#22D3EE] hover:underline shrink-0"
          >
            Send Voice Query
          </button>
        </div>
      )}

      {micError && (
        <div className="px-2 py-1 bg-[#EF4444]/10 border border-[#EF4444]/40 text-[#F87171] text-[10px]">
          {micError}
        </div>
      )}
    </div>
  )
}
