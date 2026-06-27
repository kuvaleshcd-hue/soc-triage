import React, { useState } from 'react'
import Sidebar from './components/Sidebar.jsx'
import Dashboard from './pages/Dashboard.jsx'
import TriagePage from './pages/TriagePage.jsx'
import AlertFeed from './pages/AlertFeed.jsx'
import Analytics from './pages/Analytics.jsx'

export default function App() {
  const [page, setPage] = useState('dashboard')
  const [refreshKey, setRefreshKey] = useState(0)

  const refresh = () => setRefreshKey(k => k + 1)

  const pages = {
    dashboard: <Dashboard onRefresh={refresh} />,
    triage:    <TriagePage onAlertCreated={refresh} />,
    alerts:    <AlertFeed refresh={refreshKey} />,
    analytics: <Analytics refresh={refreshKey} />,
  }

  return (
    <div style={{ display: 'flex', minHeight: '100vh' }}>
      <Sidebar active={page} onNav={setPage} />
      <main style={{ marginLeft: 220, flex: 1, minHeight: '100vh', background: 'var(--bg)' }}>
        {pages[page]}
      </main>
    </div>
  )
}
