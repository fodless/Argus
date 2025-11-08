'use client';

import { useEffect, useState, useRef } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { Shield, Clock, ChevronDown, Copy, FileText, FileJson, FileSpreadsheet, X } from 'lucide-react';
import { api, downloadBlob, ScanDetail, Vulnerability } from '@/lib/api';
import { toast } from '@/lib/toast';
import { formatDate, formatDuration } from '@/lib/utils';
import RiskGauge from '@/components/RiskGauge';

export default function ScanDetailPage() {
  const params = useParams();
  const router = useRouter();
  const scanId = params.id as string;

  const [scanDetail, setScanDetail] = useState<ScanDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [expandedVulns, setExpandedVulns] = useState<Set<string>>(new Set());
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [exporting, setExporting] = useState<string | null>(null);
  const [elapsedTime, setElapsedTime] = useState<number>(0);
  const [cancelling, setCancelling] = useState(false);
  const timerIntervalRef = useRef<NodeJS.Timeout | null>(null);
  const startTimeRef = useRef<number | null>(null);
  const previousStatusRef = useRef<string | null>(null);

  useEffect(() => {
    loadScan();

    // Auto-refresh if scan is running
    const interval = setInterval(() => {
      if (autoRefresh) {
        loadScan(true);
      }
    }, 3000);

    return () => clearInterval(interval);
  }, [scanId, autoRefresh]);

  // Effect to update elapsed time based on scan status - runs on every scanDetail change
  useEffect(() => {
    if (!scanDetail?.scan) return;

    const { scan } = scanDetail;
    const currentStatus = scan.status;

    // Check if status transitioned
    const statusTransitioned = previousStatusRef.current !== currentStatus;
    if (statusTransitioned) {
      previousStatusRef.current = currentStatus;
    }

    // Completed/Failed/Cancelled: Show final duration, stop timer
    if (currentStatus === 'completed' || currentStatus === 'failed' || currentStatus === 'cancelled') {
      if (timerIntervalRef.current) {
        clearInterval(timerIntervalRef.current);
        timerIntervalRef.current = null;
      }
      startTimeRef.current = null;

      if (scan.duration_seconds) {
        setElapsedTime(Math.max(0, Math.floor(scan.duration_seconds)));
      } else if (scan.completed_at && scan.started_at) {
        const startTime = new Date(scan.started_at).getTime();
        const endTime = new Date(scan.completed_at).getTime();
        if (!isNaN(startTime) && !isNaN(endTime)) {
          setElapsedTime(Math.max(0, Math.floor((endTime - startTime) / 1000)));
        }
      }
      return;
    }

    // Running: Start timer only if status just transitioned to running
    if (currentStatus === 'running') {
      if (scan.started_at && !timerIntervalRef.current) {
        const startTime = new Date(scan.started_at).getTime();
        if (isNaN(startTime)) return;

        startTimeRef.current = startTime;

        const updateTimer = () => {
          if (startTimeRef.current) {
            const elapsed = Math.floor((Date.now() - startTimeRef.current) / 1000);
            setElapsedTime(Math.max(0, elapsed));
          }
        };

        updateTimer();
        timerIntervalRef.current = setInterval(updateTimer, 1000);
      }
      // Timer is already running, don't restart it
      return;
    }

    // Queued: Reset
    if (currentStatus === 'queued') {
      if (timerIntervalRef.current) {
        clearInterval(timerIntervalRef.current);
        timerIntervalRef.current = null;
      }
      startTimeRef.current = null;
      setElapsedTime(0);
    }
  }, [scanDetail]);

  // Cleanup timer on unmount
  useEffect(() => {
    return () => {
      if (timerIntervalRef.current) {
        clearInterval(timerIntervalRef.current);
      }
    };
  }, []);

  const loadScan = async (silent = false) => {
    try {
      if (!silent) setLoading(true);
      const data = await api.getScan(scanId);
      setScanDetail(data);

      // Stop auto-refresh if scan is completed, failed, or cancelled
      if (data.scan.status === 'completed' || data.scan.status === 'failed' || data.scan.status === 'cancelled') {
        setAutoRefresh(false);
      }
    } catch (error) {
      console.error('Failed to load scan:', error);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  const toggleVuln = (vulnId: string) => {
    const newExpanded = new Set(expandedVulns);
    if (newExpanded.has(vulnId)) {
      newExpanded.delete(vulnId);
    } else {
      newExpanded.add(vulnId);
    }
    setExpandedVulns(newExpanded);
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    toast.success('Copied to clipboard');
  };

  const handleCancel = async () => {
    if (!confirm('Are you sure you want to cancel this scan?')) return;

    try {
      setCancelling(true);
      await api.cancelScan(scanId);
      toast.success('Scan cancellation requested');
      // Reload scan to get updated status
      await loadScan();
    } catch (error: any) {
      console.error('Failed to cancel scan:', error);
      toast.error('Failed to cancel scan', error.message);
    } finally {
      setCancelling(false);
    }
  };

  const handleExport = async (format: 'pdf' | 'json' | 'csv') => {
    try {
      setExporting(format);
      let blob: Blob;
      let filename: string;

      const urlSlug = scanDetail!.scan.target_url
        .replace('https://', '')
        .replace('http://', '')
        .replace(/\//g, '_');

      switch (format) {
        case 'pdf':
          blob = await api.exportPDF(scanId);
          filename = `argus_scan_${urlSlug}_${Date.now()}.pdf`;
          break;
        case 'json':
          blob = await api.exportJSON(scanId);
          filename = `argus_scan_${urlSlug}_${Date.now()}.json`;
          break;
        case 'csv':
          blob = await api.exportCSV(scanId);
          filename = `argus_scan_${urlSlug}_${Date.now()}.csv`;
          break;
      }

      downloadBlob(blob, filename);
      toast.success(`${format.toUpperCase()} exported successfully`);
    } catch (error) {
      console.error(`Failed to export ${format}:`, error);
      toast.error('Export failed', `Could not export scan as ${format.toUpperCase()}`);
    } finally {
      setExporting(null);
    }
  };

  const getStatusColor = (status: string) => {
    const colors: Record<string, string> = {
      running: 'var(--accent)',
      completed: 'var(--low)',
      failed: 'var(--critical)',
      queued: 'var(--text-secondary)',
      cancelled: 'var(--text-tertiary)',
    };
    return colors[status] || 'var(--text-secondary)';
  };

  const getSeverityColor = (severity: string) => {
    const colors: Record<string, string> = {
      critical: 'var(--critical)',
      high: 'var(--high)',
      medium: 'var(--medium)',
      low: 'var(--low)',
      info: 'var(--text-secondary)',
    };
    return colors[severity] || 'var(--text-secondary)';
  };

  const formatElapsedTime = (seconds: number): string => {
    // Ensure we're working with a positive number
    const absoluteSeconds = Math.max(0, Math.floor(seconds));
    const mins = Math.floor(absoluteSeconds / 60);
    const secs = absoluteSeconds % 60;
    return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  };

  if (loading) {
    return (
      <div style={{ background: 'var(--bg-primary)', minHeight: '100vh' }} className="flex items-center justify-center">
        <div className="text-center">
          <div className="inline-block w-8 h-8 border-2 rounded-full animate-spin mb-3" style={{ borderColor: 'var(--border)', borderTopColor: 'var(--accent)' }} />
          <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>Loading scan details...</p>
        </div>
      </div>
    );
  }

  if (!scanDetail) {
    return (
      <div style={{ background: 'var(--bg-primary)', minHeight: '100vh' }} className="flex items-center justify-center">
        <div className="text-center">
          <Shield size={48} className="mx-auto mb-3 opacity-30" style={{ color: 'var(--text-tertiary)' }} />
          <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>Scan not found</p>
        </div>
      </div>
    );
  }

  const { scan, vulnerabilities } = scanDetail;
  const groupedVulns = vulnerabilities.reduce((acc, vuln) => {
    if (!acc[vuln.severity]) {
      acc[vuln.severity] = [];
    }
    acc[vuln.severity].push(vuln);
    return acc;
  }, {} as Record<string, Vulnerability[]>);

  return (
    <div style={{ background: 'var(--bg-primary)', minHeight: '100vh' }}>
      <div className="max-w-[1400px] mx-auto px-6 py-8">
        {/* Header */}
        <div className="mb-8">
          <div className="flex items-start justify-between mb-4">
            <div className="flex-1">
              <div className="flex items-center space-x-3 mb-2">
                <h1 className="text-2xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>
                  {scan.target_url}
                </h1>
                <span
                  className="text-xs uppercase tracking-wide font-medium px-2 py-0.5 rounded"
                  style={{ color: getStatusColor(scan.status), borderWidth: '1px', borderColor: getStatusColor(scan.status) }}
                >
                  {scan.status}
                </span>
              </div>
              <div className="flex items-center space-x-4 text-sm" style={{ color: 'var(--text-tertiary)' }}>
                <span className="flex items-center space-x-1">
                  <Clock size={14} />
                  <span>{formatDate(scan.created_at)}</span>
                </span>
                <span>•</span>
                <span className="capitalize">{scan.scan_type}</span>
                {(scan.status === 'running' || scan.status === 'completed') && scan.started_at && (
                  <>
                    <span>•</span>
                    <span className="flex items-center space-x-1.5 font-mono" style={{ color: scan.status === 'running' ? 'var(--accent)' : 'var(--text-tertiary)' }}>
                      <span>{formatElapsedTime(elapsedTime)}</span>
                      {scan.status === 'running' && <span className="animate-pulse">⏱</span>}
                    </span>
                  </>
                )}
              </div>
            </div>

            {/* Cancel Button */}
            {(scan.status === 'running' || scan.status === 'queued') && (
              <button
                onClick={handleCancel}
                disabled={cancelling}
                className="flex items-center space-x-1.5 px-3 py-1.5 text-sm rounded border transition-opacity disabled:opacity-50"
                style={{
                  background: 'var(--bg-secondary)',
                  borderColor: 'var(--critical)',
                  color: 'var(--critical)',
                }}
              >
                {cancelling ? (
                  <div className="w-3 h-3 border-2 rounded-full animate-spin" style={{ borderColor: 'var(--border)', borderTopColor: 'var(--critical)' }} />
                ) : (
                  <X size={14} />
                )}
                <span>Cancel</span>
              </button>
            )}

            {/* Export Buttons */}
            {scan.status === 'completed' && (
              <div className="flex items-center space-x-2">
                <button
                  onClick={() => handleExport('pdf')}
                  disabled={exporting === 'pdf'}
                  className="flex items-center space-x-1.5 px-3 py-1.5 text-sm rounded border transition-opacity disabled:opacity-50"
                  style={{
                    background: 'var(--bg-secondary)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  {exporting === 'pdf' ? (
                    <div className="w-3 h-3 border-2 rounded-full animate-spin" style={{ borderColor: 'var(--border)', borderTopColor: 'var(--text-secondary)' }} />
                  ) : (
                    <FileText size={14} />
                  )}
                  <span>PDF</span>
                </button>

                <button
                  onClick={() => handleExport('json')}
                  disabled={exporting === 'json'}
                  className="flex items-center space-x-1.5 px-3 py-1.5 text-sm rounded border transition-opacity disabled:opacity-50"
                  style={{
                    background: 'var(--bg-secondary)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  {exporting === 'json' ? (
                    <div className="w-3 h-3 border-2 rounded-full animate-spin" style={{ borderColor: 'var(--border)', borderTopColor: 'var(--text-secondary)' }} />
                  ) : (
                    <FileJson size={14} />
                  )}
                  <span>JSON</span>
                </button>

                <button
                  onClick={() => handleExport('csv')}
                  disabled={exporting === 'csv'}
                  className="flex items-center space-x-1.5 px-3 py-1.5 text-sm rounded border transition-opacity disabled:opacity-50"
                  style={{
                    background: 'var(--bg-secondary)',
                    borderColor: 'var(--border)',
                    color: 'var(--text-secondary)',
                  }}
                >
                  {exporting === 'csv' ? (
                    <div className="w-3 h-3 border-2 rounded-full animate-spin" style={{ borderColor: 'var(--border)', borderTopColor: 'var(--text-secondary)' }} />
                  ) : (
                    <FileSpreadsheet size={14} />
                  )}
                  <span>CSV</span>
                </button>
              </div>
            )}
          </div>

          {/* Progress Bar (for running/queued scans) */}
          {(scan.status === 'running' || scan.status === 'queued') && (
            <div>
              <div className="flex items-center justify-between mb-1">
                <span className="text-xs" style={{ color: 'var(--text-tertiary)' }}>
                  {scan.progress_percentage}% complete
                  {scan.current_scanner && ` • Scanner ${scan.completed_checks}/${scan.total_checks}`}
                </span>
                {scan.status === 'running' && scan.progress_percentage === 100 ? (
                  <span className="text-xs" style={{ color: 'var(--text-tertiary)' }}>
                    Finalizing...
                  </span>
                ) : scan.estimated_time_remaining ? (
                  <span className="text-xs" style={{ color: 'var(--text-tertiary)' }}>
                    ~{Math.ceil(scan.estimated_time_remaining / 60)} min remaining
                  </span>
                ) : null}
              </div>
              {scan.current_scanner && (
                <div className="text-xs mb-2" style={{ color: 'var(--text-secondary)' }}>
                  Running: {scan.current_scanner}
                </div>
              )}
              <div className="rounded-full h-1.5 overflow-hidden" style={{ background: 'var(--bg-secondary)' }}>
                <div
                  className="h-full transition-all ease-in-out"
                  style={{
                    width: `${scan.progress_percentage}%`,
                    background: 'var(--accent)',
                    transitionDuration: '1500ms',
                  }}
                />
              </div>
            </div>
          )}
        </div>

        {/* Stats Grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 mb-8">
          {/* Risk Gauge */}
          <div className="lg:col-span-1 border rounded p-6 relative overflow-hidden" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            {(scan.status === 'running' || scan.status === 'queued') && (
              <div className="absolute bottom-0 left-0 h-1 rounded-b overflow-hidden" style={{ width: '100%', background: 'var(--bg-tertiary)' }}>
                <div
                  className="h-full transition-all ease-in-out"
                  style={{
                    width: `${scan.progress_percentage}%`,
                    background: 'var(--accent)',
                    transitionDuration: '1500ms',
                  }}
                />
              </div>
            )}
            <h2 className="text-sm font-medium mb-4" style={{ color: 'var(--text-secondary)' }}>Risk Score</h2>
            <RiskGauge score={scan.risk_score} />
          </div>

          {/* Vulnerability Counts */}
          <div className="lg:col-span-2 border rounded p-6 relative overflow-hidden" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            {(scan.status === 'running' || scan.status === 'queued') && (
              <div className="absolute bottom-0 left-0 h-1 rounded-b overflow-hidden" style={{ width: '100%', background: 'var(--bg-tertiary)' }}>
                <div
                  className="h-full transition-all ease-in-out"
                  style={{
                    width: `${scan.progress_percentage}%`,
                    background: 'var(--accent)',
                    transitionDuration: '1500ms',
                  }}
                />
              </div>
            )}
            <h2 className="text-sm font-medium mb-4" style={{ color: 'var(--text-secondary)' }}>Vulnerabilities Found</h2>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
              {[
                { label: 'Critical', count: scan.critical_count, severity: 'critical' },
                { label: 'High', count: scan.high_count, severity: 'high' },
                { label: 'Medium', count: scan.medium_count, severity: 'medium' },
                { label: 'Low', count: scan.low_count, severity: 'low' },
                { label: 'Info', count: scan.info_count, severity: 'info' },
              ].map((item) => (
                <div key={item.severity} className="text-center">
                  <div className="text-3xl font-mono font-semibold mb-1" style={{ color: getSeverityColor(item.severity) }}>
                    {item.count}
                  </div>
                  <div className="text-xs uppercase tracking-wide" style={{ color: 'var(--text-tertiary)' }}>{item.label}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Vulnerabilities List */}
        <div>
          <h2 className="text-xl font-semibold mb-4" style={{ color: 'var(--text-primary)' }}>
            Detailed Findings
            <span className="text-sm font-normal ml-2" style={{ color: 'var(--text-secondary)' }}>
              ({vulnerabilities.length} total)
            </span>
          </h2>

          {vulnerabilities.length === 0 ? (
            <div className="border rounded p-12 text-center" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
              <Shield size={48} className="mx-auto mb-4 opacity-30" style={{ color: scan.status === 'completed' ? 'var(--accent)' : 'var(--text-tertiary)' }} />
              <p className="text-sm mb-2" style={{ color: 'var(--text-secondary)' }}>
                {scan.status === 'completed' && 'No vulnerabilities found! Your site looks secure.'}
                {scan.status === 'running' && `Scanning in progress... ${scan.progress_percentage}% complete`}
                {scan.status === 'queued' && 'Scan queued and starting soon...'}
                {scan.status === 'failed' && 'Scan failed to complete.'}
                {scan.status === 'cancelled' && 'Scan was cancelled.'}
              </p>
              {(scan.status === 'queued' || scan.status === 'running') && (
                <p className="text-xs" style={{ color: 'var(--text-tertiary)' }}>
                  The page will automatically update as results come in.
                </p>
              )}
            </div>
          ) : (
            <div className="border rounded" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
              {vulnerabilities.map((vuln, index) => {
                const isExpanded = expandedVulns.has(vuln.id);

                return (
                  <div
                    key={vuln.id}
                    className="overflow-hidden"
                    style={{
                      borderBottom: index < vulnerabilities.length - 1 ? '1px solid var(--border)' : 'none'
                    }}
                  >
                    {/* Vulnerability Header */}
                    <button
                      onClick={() => toggleVuln(vuln.id)}
                      className="w-full p-4 text-left hover:bg-[var(--bg-tertiary)] transition-colors"
                    >
                      <div className="flex items-start justify-between">
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center space-x-3 mb-2">
                            <span
                              className="px-2 py-0.5 text-xs uppercase tracking-wide font-medium rounded"
                              style={{
                                color: getSeverityColor(vuln.severity),
                                borderWidth: '1px',
                                borderColor: getSeverityColor(vuln.severity),
                              }}
                            >
                              {vuln.severity}
                            </span>
                            {vuln.cvss_score && (
                              <span className="text-xs" style={{ color: 'var(--text-tertiary)' }}>
                                CVSS {vuln.cvss_score}
                              </span>
                            )}
                            {vuln.cwe_id && (
                              <span className="text-xs" style={{ color: 'var(--text-tertiary)' }}>{vuln.cwe_id}</span>
                            )}
                          </div>
                          <h3 className="font-medium mb-1 text-sm" style={{ color: 'var(--text-primary)' }}>{vuln.title}</h3>
                          <p className="text-xs font-mono truncate" style={{ color: 'var(--text-tertiary)' }}>{vuln.affected_url}</p>
                        </div>
                        <div
                          className="transition-transform"
                          style={{ transform: isExpanded ? 'rotate(180deg)' : 'rotate(0deg)' }}
                        >
                          <ChevronDown size={16} style={{ color: 'var(--text-tertiary)' }} />
                        </div>
                      </div>
                    </button>

                    {/* Expanded Content */}
                    {isExpanded && (
                      <div className="border-t" style={{ borderColor: 'var(--border)' }}>
                        <div className="p-4 space-y-4">
                          {/* Description */}
                          <div>
                            <h4 className="text-xs uppercase tracking-wide font-medium mb-2" style={{ color: 'var(--text-tertiary)' }}>Description</h4>
                            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>{vuln.description}</p>
                          </div>

                          {/* Affected URL */}
                          <div>
                            <h4 className="text-xs uppercase tracking-wide font-medium mb-2" style={{ color: 'var(--text-tertiary)' }}>Affected URL</h4>
                            <div className="flex items-center space-x-2">
                              <code className="flex-1 px-3 py-2 rounded text-xs font-mono truncate" style={{ background: 'var(--bg-primary)', color: 'var(--accent)' }}>
                                {vuln.affected_url}
                              </code>
                              <button
                                onClick={() => copyToClipboard(vuln.affected_url)}
                                className="p-2 rounded hover:opacity-70 transition-opacity"
                                style={{ color: 'var(--text-tertiary)' }}
                              >
                                <Copy size={14} />
                              </button>
                            </div>
                          </div>

                          {/* Evidence */}
                          {vuln.evidence && (
                            <div>
                              <h4 className="text-xs uppercase tracking-wide font-medium mb-2" style={{ color: 'var(--text-tertiary)' }}>Evidence</h4>
                              <pre className="p-3 rounded text-xs overflow-x-auto font-mono" style={{ background: 'var(--bg-primary)', color: 'var(--text-secondary)' }}>
                                {vuln.evidence}
                              </pre>
                            </div>
                          )}

                          {/* Remediation */}
                          <div>
                            <h4 className="text-xs uppercase tracking-wide font-medium mb-2" style={{ color: 'var(--text-tertiary)' }}>Remediation</h4>
                            <p className="text-sm whitespace-pre-line" style={{ color: 'var(--text-secondary)' }}>{vuln.remediation}</p>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
