import React from 'react'
import SecurityAssistantConsole from '../chatbot/SecurityAssistantConsole'

export default function SecurityAssistantPage() {
  return (
    <div className="space-y-2">
      <div>
        <h1 className="text-[16px] font-semibold text-[#E6EEF8]">CyberSentinel Security Assistant</h1>
        <p className="text-[11px] font-mono text-[#5F7492]">
          EVIDENCE-GROUNDED SOC CONSOLE · LANGGRAPH AGENT DELEGATION · PERSISTENT HISTORY
        </p>
      </div>
      <SecurityAssistantConsole />
    </div>
  )
}
