import React, { useEffect, useState } from 'react';
import { Routes, Route } from 'react-router-dom';
import { Layout } from './components/Layout';
import { Dashboard } from './pages/Dashboard';
import { AnalyzePage } from './pages/Analyze';
import { HistoryPage } from './pages/History';
import { ThreatIntelPage } from './pages/ThreatIntel';
import { SettingsPage } from './pages/Settings';
import { ReportPage } from './pages/Report';
import { detectBackend, getModeLabel } from './api';

export default function App() {
  const [backend, setBackend] = useState<boolean | null>(null);
  const [modeLabel, setModeLabel] = useState('Checking...');

  useEffect(() => {
    detectBackend().then((ok) => {
      setBackend(ok);
      setModeLabel(getModeLabel());
    });
  }, []);

  return (
    <Layout modeLabel={modeLabel} backend={backend}>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/analyze" element={<AnalyzePage />} />
        <Route path="/history" element={<HistoryPage />} />
        <Route path="/threat-intel" element={<ThreatIntelPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/report/:id" element={<ReportPage />} />
      </Routes>
    </Layout>
  );
}
