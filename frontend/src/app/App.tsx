import { IncidentsPage } from '../pages/IncidentsPage'
import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { AppShell } from '../components/layout/AppShell'
import { AuthLayout } from '../components/layout/AuthLayout'
import { ProfilePage } from '../pages/account/ProfilePage'
import { SecurityPage } from '../pages/account/SecurityPage'
import { SessionsPage } from '../pages/account/SessionsPage'
import { AdminAuditPage } from '../pages/admin/AdminAuditPage'
import { AdminUsersPage } from '../pages/admin/AdminUsersPage'
import { AnalyzerPage } from '../pages/AnalyzerPage'
import { ForgotPasswordPage } from '../pages/auth/ForgotPasswordPage'
import { LoginPage } from '../pages/auth/LoginPage'
import { RegisterPage } from '../pages/auth/RegisterPage'
import { ResetPasswordPage } from '../pages/auth/ResetPasswordPage'
import { VerifyEmailPage } from '../pages/auth/VerifyEmailPage'
import { DashboardPage } from '../pages/DashboardPage'
import { HistoryPage } from '../pages/HistoryPage'
import { NotFoundPage } from '../pages/NotFoundPage'
import { ReportsPage } from '../pages/ReportsPage'
import { DemoPage } from '../pages/DemoPage'
import { ScannerPage } from '../pages/ScannerPage'
import { SettingsPage } from '../pages/SettingsPage'
import { ApiStatusProvider } from './ApiStatusProvider'
import { AuthProvider } from './AuthProvider'
import { GuestOnly, RequireAccounts, RequirePermission, RequireSession } from './guards'
import { PreferencesProvider } from './PreferencesProvider'
import { SamplesProvider } from './SamplesProvider'

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AuthLayout />}>
        <Route
          path="login"
          element={
            <GuestOnly>
              <LoginPage />
            </GuestOnly>
          }
        />
        <Route
          path="register"
          element={
            <GuestOnly>
              <RegisterPage />
            </GuestOnly>
          }
        />
        <Route path="forgot-password" element={<ForgotPasswordPage />} />
        <Route path="reset-password" element={<ResetPasswordPage />} />
        <Route path="verify-email" element={<VerifyEmailPage />} />
      </Route>
      <Route element={<RequireSession />}>
        <Route element={<AppShell />}>
          <Route index element={<DashboardPage />} />
          <Route path="analyze" element={<AnalyzerPage />} />
          <Route path="scan" element={<ScannerPage />} />
          <Route path="history" element={<HistoryPage />} />
          <Route path="incidents" element={<RequirePermission permission="incident:read"><IncidentsPage /></RequirePermission>} />
          <Route path="demo" element={<DemoPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="account" element={<RequireAccounts />}>
            <Route index element={<ProfilePage />} />
            <Route path="security" element={<SecurityPage />} />
            <Route path="sessions" element={<SessionsPage />} />
          </Route>
          <Route
            path="admin/users"
            element={
              <RequirePermission permission="users:read">
                <AdminUsersPage />
              </RequirePermission>
            }
          />
          <Route
            path="admin/audit"
            element={
              <RequirePermission permission="audit:read">
                <AdminAuditPage />
              </RequirePermission>
            }
          />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  )
}

export function App() {
  return (
    <PreferencesProvider>
      <ApiStatusProvider>
        <AuthProvider>
          <SamplesProvider>
            <BrowserRouter>
              <AppRoutes />
            </BrowserRouter>
          </SamplesProvider>
        </AuthProvider>
      </ApiStatusProvider>
    </PreferencesProvider>
  )
}
