import React, { Suspense, lazy } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './contexts/AuthContext'
import { SocSocketProvider } from './contexts/SocSocketContext'
import SocLayout from './layouts/SocLayout'
import LoginPage from './pages/LoginPage'

const SecurityCommandCenterPage = lazy(() => import('./pages/SecurityCommandCenterPage'))
const AgentCommandCenterPage = lazy(() => import('./pages/AgentCommandCenterPage'))
const PhishingDetectionLabPage = lazy(() => import('./pages/PhishingDetectionLabPage'))
const IntrusionDetectionPage = lazy(() => import('./pages/IntrusionDetectionPage'))
const MalwareAnalysisLabPage = lazy(() => import('./pages/MalwareAnalysisLabPage'))
const ThreatIntelligenceHubPage = lazy(() => import('./pages/ThreatIntelligenceHubPage'))
const InvestigationWorkspacePage = lazy(() => import('./pages/InvestigationWorkspacePage'))
const IncidentResponseCenterPage = lazy(() => import('./pages/IncidentResponseCenterPage'))
const NetworkSecurityMapPage = lazy(() => import('./pages/NetworkSecurityMapPage'))
const SecurityAlertCenterPage = lazy(() => import('./pages/SecurityAlertCenterPage'))
const AnalyticsReportsPage = lazy(() => import('./pages/AnalyticsReportsPage'))
const AssetProtectionPage = lazy(() => import('./pages/AssetProtectionPage'))
const AuditActivityLogsPage = lazy(() => import('./pages/AuditActivityLogsPage'))
const AdministrationSettingsPage = lazy(() => import('./pages/AdministrationSettingsPage'))
const SecurityAssistantPage = lazy(() => import('./pages/SecurityAssistantPage'))
const DatasetModelRegistryPage = lazy(() => import('./pages/DatasetModelRegistryPage'))
const ThreatHuntingPage = lazy(() => import('./pages/ThreatHuntingPage'))
const ProviderHealthPage = lazy(() => import('./pages/ProviderHealthPage'))
const AttackChainExplorerPage = lazy(() => import('./pages/AttackChainExplorerPage'))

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
          <Suspense
            fallback={
              <div className="min-h-screen bg-[#070D18] flex items-center justify-center font-mono text-[12px] text-[#22D3EE]">
                LOADING SOC MODULE...
              </div>
            }
          >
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
                <Route path="attack-chain" element={<AttackChainExplorerPage />} />
                <Route path="hunting" element={<ThreatHuntingPage />} />
                <Route path="responses" element={<IncidentResponseCenterPage />} />
                <Route path="network" element={<NetworkSecurityMapPage />} />
                <Route path="alerts" element={<SecurityAlertCenterPage />} />
                <Route path="datasets-models" element={<DatasetModelRegistryPage />} />
                <Route path="providers" element={<ProviderHealthPage />} />
                <Route path="analytics" element={<AnalyticsReportsPage />} />
                <Route path="assets" element={<AssetProtectionPage />} />
                <Route path="audit" element={<AuditActivityLogsPage />} />
                <Route path="admin" element={<AdministrationSettingsPage />} />
                <Route path="assistant" element={<SecurityAssistantPage />} />
              </Route>
            </Routes>
          </Suspense>
        </BrowserRouter>
      </SocSocketProvider>
    </AuthProvider>
  )
}
