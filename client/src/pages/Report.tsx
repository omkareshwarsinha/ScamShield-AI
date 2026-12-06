import React, { useEffect, useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import { getReport } from '../api';
import type { HistoryItem } from '../types';
import { RiskReport } from '../components/RiskReport';
import { Icons } from '../components/Layout';

export function ReportPage() {
  const { id } = useParams();
  const [item, setItem] = useState<HistoryItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!id) return;
    setLoading(true); setError('');
    getReport(id)
      .then(setItem)
      .catch((e: any) => setError(e.message || 'Failed to load report.'))
      .finally(() => setLoading(false));
  }, [id]);

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-kicker">Analysis Report</div>
          <h1 className="page-title">Report details</h1>
          <p className="page-desc">{item ? `Recorded ${new Date(item.createdAt).toLocaleString()} · ${item.inputType.toUpperCase()} · ID ${item.id}` : 'Review the full evidence and recommendations for this analysis.'}</p>
        </div>
        <div className="header-actions">
          <Link to="/history" className="btn btn-secondary">Back to history</Link>
          <Link to="/analyze" className="btn btn-primary">{Icons.analyze}<span>New analysis</span></Link>
        </div>
      </div>

      {loading && <div className="card card-pad"><div className="loading-row"><div className="spinner" />Loading report...</div></div>}
      {error && <div className="notice error">{error} <div style={{ marginTop: 8 }}><Link to="/history" className="btn btn-secondary btn-sm">Go to history</Link></div></div>}
      {item && <RiskReport report={item.report} />}
    </div>
  );
}
