import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { AppShell } from '../components/layout/AppShell'
import { AnalyzerPage } from '../pages/AnalyzerPage'
import { DashboardPage } from '../pages/DashboardPage'
import { HistoryPage } from '../pages/HistoryPage'
import { NotFoundPage } from '../pages/NotFoundPage'
import { ReportsPage } from '../pages/ReportsPage'
import { ScannerPage } from '../pages/ScannerPage'
import { SettingsPage } from '../pages/SettingsPage'
import { ApiStatusProvider } from './ApiStatusProvider'
import { PreferencesProvider } from './PreferencesProvider'

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<DashboardPage />} />
        <Route path="analyze" element={<AnalyzerPage />} />
        <Route path="scan" element={<ScannerPage />} />
        <Route path="history" element={<HistoryPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}

export function App() {
  return (
    <PreferencesProvider>
      <ApiStatusProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </ApiStatusProvider>
    </PreferencesProvider>
  )
}
