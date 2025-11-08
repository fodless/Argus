'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { api, Scan } from '@/lib/api';
import { toast } from '@/lib/toast';
import { formatRelativeTime } from '@/lib/utils';
import { ArrowRight, AlertTriangle, Shield, Activity, Trash2 } from 'lucide-react';

interface Stats {
  totalScans: number;
  criticalCount: number;
  avgRiskScore: number;
  activeScans: number;
}

export default function Dashboard() {
  const [stats, setStats] = useState<Stats>({
    totalScans: 0,
    criticalCount: 0,
    avgRiskScore: 0,
    activeScans: 0,
  });
  const [recentScans, setRecentScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadDashboardData();

    // Auto-refresh every 3 seconds to check for active scans
    const interval = setInterval(() => {
      loadDashboardData(true); // Silent refresh
    }, 3000);

    return () => clearInterval(interval);
  }, []);

  const loadDashboardData = async (silent = false) => {
    try {
      if (!silent) setLoading(true);
      const data = await api.getScans({ limit: 10 });
      setRecentScans(data.scans);

      const totalScans = data.total;
      const criticalCount = data.scans.reduce((sum, s) => sum + s.critical_count, 0);
      const avgRiskScore = data.scans.length > 0
        ? Math.round(data.scans.reduce((sum, s) => sum + s.risk_score, 0) / data.scans.length)
        : 0;
      const activeScans = data.scans.filter(s => s.status === 'running' || s.status === 'queued').length;

      setStats({ totalScans, criticalCount, avgRiskScore, activeScans });
    } catch (error) {
      console.error('Failed to load dashboard data:', error);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  const handleClearAll = async () => {
    if (!confirm('Are you sure you want to delete all scans? This action cannot be undone.')) return;

    try {
      await api.deleteAllScans();
      setRecentScans([]);
      setStats({ totalScans: 0, criticalCount: 0, avgRiskScore: 0, activeScans: 0 });
      toast.success('All scans deleted successfully');
    } catch (error) {
      console.error('Failed to delete all scans:', error);
      toast.error('Failed to delete all scans');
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

  return (
    <div style={{ background: 'var(--bg-primary)', minHeight: '100vh' }}>
      <div className="max-w-[1400px] mx-auto px-6 py-8">
        {/* Header */}
        <div className="mb-8">
          <h1 className="text-2xl font-semibold mb-1" style={{ color: 'var(--text-primary)' }}>
            Security Dashboard
          </h1>
          <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
            Real-time vulnerability monitoring and scan management
          </p>
        </div>

        {/* Stats Grid */}
        <div className="grid grid-cols-4 gap-4 mb-8">
          <div className="border rounded p-4" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs uppercase tracking-wide" style={{ color: 'var(--text-tertiary)' }}>
                Total Scans
              </span>
              <Shield size={16} style={{ color: 'var(--text-tertiary)' }} />
            </div>
            <div className="text-3xl font-mono font-semibold" style={{ color: 'var(--text-primary)' }}>
              {loading ? '-' : stats.totalScans}
            </div>
          </div>

          <div className="border rounded p-4" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs uppercase tracking-wide" style={{ color: 'var(--text-tertiary)' }}>
                Critical Issues
              </span>
              <AlertTriangle size={16} style={{ color: 'var(--critical)' }} />
            </div>
            <div className="text-3xl font-mono font-semibold" style={{ color: 'var(--critical)' }}>
              {loading ? '-' : stats.criticalCount}
            </div>
          </div>

          <div className="border rounded p-4" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs uppercase tracking-wide" style={{ color: 'var(--text-tertiary)' }}>
                Avg Risk Score
              </span>
              <Activity size={16} style={{ color: 'var(--text-tertiary)' }} />
            </div>
            <div className="text-3xl font-mono font-semibold" style={{
              color: stats.avgRiskScore > 70 ? 'var(--critical)' : stats.avgRiskScore > 40 ? 'var(--medium)' : 'var(--accent)'
            }}>
              {loading ? '-' : stats.avgRiskScore}
            </div>
          </div>

          <div className="border rounded p-4" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs uppercase tracking-wide" style={{ color: 'var(--text-tertiary)' }}>
                Active Scans
              </span>
              <div className="w-2 h-2 rounded-full" style={{ background: 'var(--accent)' }} />
            </div>
            <div className="text-3xl font-mono font-semibold" style={{ color: 'var(--text-primary)' }}>
              {loading ? '-' : stats.activeScans}
            </div>
          </div>
        </div>

        {/* Split Layout: Recent Scans + About */}
        <div className="grid grid-cols-2 gap-4">
          {/* Recent Scans - Left Side */}
          <div className="border rounded" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            <div className="flex items-center justify-between p-4 border-b" style={{ borderColor: 'var(--border)' }}>
              <h2 className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                Recent Scans
              </h2>
              <div className="flex items-center space-x-3">
                {stats.totalScans > 0 && (
                  <button
                    onClick={handleClearAll}
                    className="flex items-center space-x-1 text-sm px-2 py-1 rounded hover:opacity-70 transition-opacity"
                    style={{ color: 'var(--critical)', background: 'rgba(255, 59, 59, 0.1)' }}
                  >
                    <Trash2 size={12} />
                    <span>Clear All</span>
                  </button>
                )}
                <Link href="/scans" className="flex items-center space-x-1 text-sm hover:opacity-70 transition-opacity" style={{ color: 'var(--accent)' }}>
                  <span>View all</span>
                  <ArrowRight size={14} />
                </Link>
              </div>
            </div>

            {loading ? (
              <div className="p-12 text-center" style={{ color: 'var(--text-secondary)' }}>
                <div className="inline-block w-5 h-5 border-2 rounded-full animate-pulse" style={{ borderColor: 'var(--border)' }} />
              </div>
            ) : recentScans.length === 0 ? (
              <div className="p-12 text-center" style={{ color: 'var(--text-secondary)' }}>
                <Shield size={32} className="mx-auto mb-3 opacity-30" />
                <p className="text-sm">No scans yet. Create your first scan to get started.</p>
                <Link href="/scans/new">
                  <button className="mt-4 px-4 py-2 text-sm rounded" style={{ background: 'var(--accent)', color: 'var(--bg-primary)' }}>
                    New Scan
                  </button>
                </Link>
              </div>
            ) : (
              <div className="p-4 space-y-2">
                {recentScans.slice(0, 5).map((scan) => (
                  <Link key={scan.id} href={`/scans/${scan.id}`}>
                    <div className="border rounded p-3 hover:bg-[var(--bg-tertiary)] transition-colors" style={{ borderColor: 'var(--border)' }}>
                      <div className="flex items-start justify-between mb-2">
                        <div className="flex-1 min-w-0">
                          <div className="font-mono text-sm truncate" style={{ color: 'var(--text-primary)' }}>
                            {scan.target_url}
                          </div>
                          <div className="text-xs mt-0.5" style={{ color: 'var(--text-tertiary)' }}>
                            {scan.scan_type} • {formatRelativeTime(scan.created_at)}
                          </div>
                        </div>
                        <span className="font-mono font-semibold ml-3" style={{
                          color: scan.risk_score > 70 ? 'var(--critical)' : scan.risk_score > 40 ? 'var(--medium)' : 'var(--accent)'
                        }}>
                          {scan.risk_score}
                        </span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-xs uppercase tracking-wide font-medium" style={{ color: getStatusColor(scan.status) }}>
                          {scan.status}
                        </span>
                        <div className="flex items-center space-x-1.5">
                          {scan.critical_count > 0 && (
                            <span className="text-xs px-1.5 py-0.5 rounded" style={{ background: 'rgba(255, 59, 59, 0.1)', color: 'var(--critical)' }}>
                              {scan.critical_count}C
                            </span>
                          )}
                          {scan.high_count > 0 && (
                            <span className="text-xs px-1.5 py-0.5 rounded" style={{ background: 'rgba(255, 140, 0, 0.1)', color: 'var(--high)' }}>
                              {scan.high_count}H
                            </span>
                          )}
                          {scan.medium_count > 0 && (
                            <span className="text-xs px-1.5 py-0.5 rounded" style={{ background: 'rgba(255, 215, 0, 0.1)', color: 'var(--medium)' }}>
                              {scan.medium_count}M
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </Link>
                ))}
              </div>
            )}
          </div>

          {/* About This Project - Right Side */}
          <div className="border rounded p-6" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            <h2 className="font-semibold mb-4" style={{ color: 'var(--text-primary)' }}>
              About This Project
            </h2>

            <div className="space-y-4 text-sm" style={{ color: 'var(--text-secondary)' }}>
              <p>
                <strong style={{ color: 'var(--text-primary)' }}>Argus</strong> is an automated web application security scanner
                designed to detect OWASP Top 10 vulnerabilities.
              </p>

              <div>
                <div className="text-xs uppercase tracking-wide mb-2" style={{ color: 'var(--text-tertiary)' }}>
                  Scan Types
                </div>
                <ul className="space-y-1 text-sm">
                  <li><span style={{ color: 'var(--accent)' }}>•</span> SQL Injection Detection</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Cross-Site Scripting (XSS)</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Security Headers Analysis</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> SSL/TLS Configuration</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Authentication Testing</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Information Disclosure</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Port Scanning</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Subdomain Enumeration</li>
                </ul>
              </div>

              <div>
                <div className="text-xs uppercase tracking-wide mb-2" style={{ color: 'var(--text-tertiary)' }}>
                  Features
                </div>
                <ul className="space-y-1 text-sm">
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Real-time scan progress monitoring</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Comprehensive vulnerability reports</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Export to PDF, JSON, CSV</li>
                  <li><span style={{ color: 'var(--accent)' }}>•</span> Risk scoring and severity classification</li>
                </ul>
              </div>

              <div className="pt-4 border-t" style={{ borderColor: 'var(--border)' }}>
                <div className="text-xs" style={{ color: 'var(--text-tertiary)' }}>
                  Stack: FastAPI • PostgreSQL • Next.js • TypeScript
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
