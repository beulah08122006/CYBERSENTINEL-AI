import React from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './contexts/AuthContext'
import { SocSocketProvider } from './contexts/SocSocketContext'
import SocLayout from './layouts/SocLayout'
import LoginPage from './pages/LoginPage'
import SecurityCommandCenterPage from './pages/SecurityCommandCenterPage'
import AgentCommandCenterPage from './pages/AgentCommandCenterPage'
import PhishingDetectionLabPage from './pages/PhishingDetectionLabPage'
import IntrusionDetectionPage from './pages/IntrusionDetectionPage'
import MalwareAnalysisLabPage from './pages/MalwareAnalysisLabPage'
import ThreatIntelligenceHubPage from './pages/ThreatIntelligenceHubPage'
import InvestigationWorkspacePage from './pages/InvestigationWorkspacePage'
import IncidentResponseCenterPage from './pages/IncidentResponseCenterPage'
import NetworkSecurityMapPage from './pages/NetworkSecurityMapPage'
import SecurityAlertCenterPage from './pages/SecurityAlertCenterPage'
import AnalyticsReportsPage from './pages/AnalyticsReportsPage'
import AssetProtectionPage from './pages/AssetProtectionPage'
import AuditActivityLogsPage from './pages/AuditActivityLogsPage'
import AdministrationSettingsPage from './pages/AdministrationSettingsPage'
import SecurityAssistantPage from './pages/SecurityAssistantPage'

function ProtectedRoute({ children }) {
  const { user, loading } = useAuth()
  if (loading) {
    return (
      <div className="min-h-screen bg-[#070D18] flex items-center justify-center font-mono text-[12px] text-[#22D3EE]">
        INITIALIZING CYBERSENTINEL SESSION...
      </div>
    )
  }
  if (!user) return <Navigate to="/login" replace />
  return children
}

export default function App() {
  return (
    <AuthProvider>
      <SocSocketProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <SocLayout />
                </ProtectedRoute>
              }
            >
              <Route index element={<SecurityCommandCenterPage />} />
              <Route path="agents" element={<AgentCommandCenterPage />} />
              <Route path="phishing" element={<PhishingDetectionLabPage />} />
              <Route path="intrusion" element={<IntrusionDetectionPage />} />
              <Route path="malware" element={<MalwareAnalysisLabPage />} />
              <Route path="intelligence" element={<ThreatIntelligenceHubPage />} />
              <Route path="investigations" element={<InvestigationWorkspacePage />} />
              <Route path="responses" element={<IncidentResponseCenterPage />} />
              <Route path="network" element={<NetworkSecurityMapPage />} />
              <Route path="alerts" element={<SecurityAlertCenterPage />} />
              <Route path="analytics" element={<AnalyticsReportsPage />} />
              <Route path="assets" element={<AssetProtectionPage />} />
              <Route path="audit" element={<AuditActivityLogsPage />} />
              <Route path="admin" element={<AdministrationSettingsPage />} />
              <Route path="assistant" element={<SecurityAssistantPage />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </SocSocketProvider>
    </AuthProvider>
  )
}
