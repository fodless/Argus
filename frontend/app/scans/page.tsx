'use client';

import { useEffect, useState, useRef } from 'react';
import Link from 'next/link';
import { Shield, Search, Filter, Trash2, Plus } from 'lucide-react';
import { api, Scan } from '@/lib/api';
import { toast } from '@/lib/toast';
import { formatRelativeTime, formatDuration } from '@/lib/utils';

export default function ScansPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('');
  const scansRef = useRef<Scan[]>([]);

  // Update ref when scans change
  useEffect(() => {
    scansRef.current = scans;
  }, [scans]);

  useEffect(() => {
    loadScans();
  }, [statusFilter]);

  // Separate effect for auto-refresh
  useEffect(() => {
    const interval = setInterval(() => {
      const hasActiveScans = scansRef.current.some(s => s.status === 'running' || s.status === 'queued');
      if (hasActiveScans) {
        loadScans(true); // Silent refresh
      }
    }, 3000);

    return () => clearInterval(interval);
  }, []);

  const loadScans = async (silent = false) => {
    try {
      if (!silent) setLoading(true);
      const data = await api.getScans({
        limit: 50,
        status: statusFilter || undefined,
      });
      setScans(data.scans);
    } catch (error) {
      console.error('Failed to load scans:', error);
    } finally {
      if (!silent) setLoading(false);
    }
  };

  const handleDelete = async (scanId: string) => {
    if (!confirm('Are you sure you want to delete this scan?')) return;

    try {
      await api.deleteScan(scanId);
      setScans(scans.filter((s) => s.id !== scanId));
      toast.success('Scan deleted successfully');
    } catch (error) {
      console.error('Failed to delete scan:', error);
      toast.error('Failed to delete scan');
    }
  };

  const filteredScans = scans.filter((scan) =>
    scan.target_url.toLowerCase().includes(searchQuery.toLowerCase())
  );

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
        <div className="flex items-center justify-between mb-8">
          <div>
            <h1 className="text-2xl font-semibold mb-1" style={{ color: 'var(--text-primary)' }}>
              Security Scans
            </h1>
            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
              {filteredScans.length} {filteredScans.length === 1 ? 'scan' : 'scans'}
            </p>
          </div>

          <Link href="/scans/new">
            <button
              className="flex items-center space-x-1.5 px-3 py-1.5 text-sm font-medium rounded hover:opacity-80 transition-opacity"
              style={{ background: 'var(--accent)', color: 'var(--bg-primary)' }}
            >
              <Plus size={14} />
              <span>New Scan</span>
            </button>
          </Link>
        </div>

        {/* Filters */}
        <div className="flex flex-col sm:flex-row gap-3 mb-6">
          {/* Search */}
          <div className="flex-1 relative">
            <Search size={14} className="absolute left-3 top-1/2 transform -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by URL..."
              className="w-full pl-9 pr-3 py-2 text-sm rounded border"
              style={{
                background: 'var(--bg-secondary)',
                borderColor: 'var(--border)',
                color: 'var(--text-primary)',
              }}
            />
          </div>

          {/* Status Filter */}
          <div className="relative">
            <Filter size={14} className="absolute left-3 top-1/2 transform -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="pl-9 pr-8 py-2 text-sm rounded border appearance-none cursor-pointer"
              style={{
                background: 'var(--bg-secondary)',
                borderColor: 'var(--border)',
                color: 'var(--text-primary)',
              }}
            >
              <option value="">All Status</option>
              <option value="queued">Queued</option>
              <option value="running">Running</option>
              <option value="completed">Completed</option>
              <option value="failed">Failed</option>
              <option value="cancelled">Cancelled</option>
            </select>
          </div>
        </div>

        {/* Scans List */}
        {loading ? (
          <div className="p-12 text-center" style={{ color: 'var(--text-secondary)' }}>
            <div className="inline-block w-5 h-5 border-2 rounded-full animate-pulse" style={{ borderColor: 'var(--border)' }} />
          </div>
        ) : filteredScans.length === 0 ? (
          <div className="border rounded p-12 text-center" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            <Shield size={32} className="mx-auto mb-3 opacity-30" style={{ color: 'var(--text-tertiary)' }} />
            <p className="text-sm mb-4" style={{ color: 'var(--text-secondary)' }}>
              {searchQuery ? 'No scans found matching your search' : 'No scans yet'}
            </p>
            {!searchQuery && (
              <Link href="/scans/new">
                <button className="px-4 py-2 text-sm rounded" style={{ background: 'var(--accent)', color: 'var(--bg-primary)' }}>
                  Create your first scan
                </button>
              </Link>
            )}
          </div>
        ) : (
          <div className="border rounded" style={{ borderColor: 'var(--border)', background: 'var(--bg-secondary)' }}>
            {filteredScans.map((scan, index) => (
              <div
                key={scan.id}
                className="group"
                style={{
                  borderBottom: index < filteredScans.length - 1 ? '1px solid var(--border)' : 'none'
                }}
              >
                <Link href={`/scans/${scan.id}`}>
                  <div className="p-4 hover:bg-[var(--bg-tertiary)] transition-colors">
                    <div className="flex items-start justify-between">
                      <div className="flex-1 min-w-0">
                        <div className="flex items-center space-x-3 mb-2">
                          <h3 className="font-mono text-sm truncate" style={{ color: 'var(--text-primary)' }}>
                            {scan.target_url}
                          </h3>
                          <span
                            className="text-xs uppercase tracking-wide font-medium"
                            style={{ color: getStatusColor(scan.status) }}
                          >
                            {scan.status}
                          </span>
                          {scan.status === 'running' && (
                            <span className="text-xs font-mono" style={{ color: 'var(--text-tertiary)' }}>
                              {scan.progress_percentage}%
                            </span>
                          )}
                        </div>

                        <div className="flex items-center space-x-4 text-xs mb-3" style={{ color: 'var(--text-tertiary)' }}>
                          <span>{formatRelativeTime(scan.created_at)}</span>
                          <span>•</span>
                          <span className="capitalize">{scan.scan_type}</span>
                          {scan.duration_seconds && (
                            <>
                              <span>•</span>
                              <span>{formatDuration(scan.duration_seconds)}</span>
                            </>
                          )}
                        </div>

                        {/* Vulnerabilities */}
                        {scan.total_vulnerabilities > 0 && (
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
                            {scan.low_count > 0 && (
                              <span className="text-xs px-1.5 py-0.5 rounded" style={{ background: 'rgba(74, 158, 255, 0.1)', color: 'var(--low)' }}>
                                {scan.low_count}L
                              </span>
                            )}
                          </div>
                        )}
                      </div>

                      {/* Risk Score & Actions */}
                      <div className="flex items-center space-x-4 ml-6">
                        <div className="text-right">
                          <div
                            className="text-2xl font-mono font-semibold"
                            style={{
                              color: scan.risk_score > 70 ? 'var(--critical)' : scan.risk_score > 40 ? 'var(--medium)' : 'var(--accent)'
                            }}
                          >
                            {scan.risk_score}
                          </div>
                          <div className="text-xs" style={{ color: 'var(--text-tertiary)' }}>risk</div>
                        </div>

                        <button
                          onClick={(e) => {
                            e.preventDefault();
                            handleDelete(scan.id);
                          }}
                          className="p-2 rounded hover:opacity-70 transition-opacity"
                          style={{ color: 'var(--text-tertiary)' }}
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>
                  </div>
                </Link>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
