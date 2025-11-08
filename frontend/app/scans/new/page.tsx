'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { Shield, Zap, Settings, ArrowRight, AlertCircle } from 'lucide-react';
import { api } from '@/lib/api';

export default function NewScanPage() {
  const router = useRouter();
  const [url, setUrl] = useState('');
  const [scanType, setScanType] = useState<'quick' | 'full'>('full');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const scanTypes = [
    {
      value: 'quick',
      label: 'Quick Scan',
      description: 'Basic security headers and SSL/TLS checks',
      duration: '~30 seconds',
      icon: Zap,
      checks: ['Security Headers', 'SSL/TLS Configuration'],
    },
    {
      value: 'full',
      label: 'Full Scan',
      description: 'Comprehensive deep security assessment',
      duration: '2-5 minutes',
      icon: Shield,
      checks: ['Top 100 Ports', '80+ SQL Injections', 'XSS Vectors', 'Security Headers', 'SSL/TLS Deep', 'Auth Testing', 'Info Disclosure', 'Subdomains'],
    },
  ];

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const result = await api.createScan({
        target_url: url,
        scan_type: scanType,
      });

      // Redirect to scan details page
      router.push(`/scans/${result.scan_id}`);
    } catch (err: any) {
      setError(err.message || 'Failed to create scan');
      setLoading(false);
    }
  };

  return (
    <div style={{ background: 'var(--bg-primary)', minHeight: '100vh' }}>
      <div className="max-w-[900px] mx-auto px-6 py-8">
        {/* Header */}
        <div className="mb-8">
          <h1 className="text-2xl font-semibold mb-1" style={{ color: 'var(--text-primary)' }}>
            New Security Scan
          </h1>
          <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
            Enter a target URL to begin security assessment
          </p>
        </div>

        {/* Form */}
        <form onSubmit={handleSubmit} className="space-y-6">
          {/* URL Input */}
          <div>
            <label htmlFor="url" className="block text-sm font-medium mb-2" style={{ color: 'var(--text-secondary)' }}>
              Target URL
            </label>
            <input
              id="url"
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              required
              className="w-full px-3 py-2 text-sm rounded border font-mono"
              style={{
                background: 'var(--bg-secondary)',
                borderColor: 'var(--border)',
                color: 'var(--text-primary)',
              }}
            />
            <p className="mt-2 text-xs" style={{ color: 'var(--text-tertiary)' }}>
              ⚠️ Only scan websites you own or have permission to test
            </p>
          </div>

          {/* Scan Type Selection */}
          <div>
            <label className="block text-sm font-medium mb-4" style={{ color: 'var(--text-secondary)' }}>
              Scan Type
            </label>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {scanTypes.map((type) => {
                const Icon = type.icon;
                const isSelected = scanType === type.value;

                return (
                  <button
                    key={type.value}
                    type="button"
                    onClick={() => setScanType(type.value as any)}
                    className="p-4 rounded border text-left transition-colors"
                    style={{
                      background: isSelected ? 'var(--bg-tertiary)' : 'var(--bg-secondary)',
                      borderColor: isSelected ? 'var(--accent)' : 'var(--border)',
                      borderWidth: isSelected ? '2px' : '1px',
                    }}
                  >
                    <Icon size={20} className="mb-3" style={{ color: isSelected ? 'var(--accent)' : 'var(--text-tertiary)' }} />
                    <h3 className="font-medium mb-1 text-sm" style={{ color: 'var(--text-primary)' }}>{type.label}</h3>
                    <p className="text-xs mb-2" style={{ color: 'var(--text-tertiary)' }}>{type.description}</p>
                    <div className="text-xs mb-3" style={{ color: isSelected ? 'var(--accent)' : 'var(--text-secondary)' }}>~{type.duration}</div>
                    <div className="space-y-1">
                      {type.checks.slice(0, 3).map((check) => (
                        <div key={check} className="text-xs flex items-center" style={{ color: 'var(--text-tertiary)' }}>
                          <span className="w-1 h-1 rounded-full mr-2" style={{ background: 'var(--text-tertiary)' }} />
                          {check}
                        </div>
                      ))}
                      {type.checks.length > 3 && (
                        <div className="text-xs" style={{ color: 'var(--text-tertiary)' }}>
                          +{type.checks.length - 3} more
                        </div>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Error Message */}
          {error && (
            <div
              className="flex items-center space-x-2 p-3 rounded border"
              style={{
                background: 'rgba(255, 59, 59, 0.1)',
                borderColor: 'var(--critical)',
                color: 'var(--critical)',
              }}
            >
              <AlertCircle size={16} className="flex-shrink-0" />
              <span className="text-sm">{error}</span>
            </div>
          )}

          {/* Submit Button */}
          <button
            type="submit"
            disabled={loading || !url}
            className="w-full flex items-center justify-center space-x-2 px-4 py-3 text-sm font-medium rounded transition-opacity disabled:opacity-50 disabled:cursor-not-allowed"
            style={{
              background: loading || !url ? 'var(--text-tertiary)' : 'var(--accent)',
              color: 'var(--bg-primary)',
            }}
          >
            {loading ? (
              <>
                <div className="w-4 h-4 border-2 rounded-full animate-spin" style={{ borderColor: 'var(--bg-primary)', borderTopColor: 'transparent' }} />
                <span>Starting scan...</span>
              </>
            ) : (
              <>
                <span>Start Scan</span>
                <ArrowRight size={16} />
              </>
            )}
          </button>
        </form>

        {/* Legal Notice */}
        <div
          className="mt-6 p-4 rounded border"
          style={{
            background: 'rgba(255, 215, 0, 0.05)',
            borderColor: 'var(--medium)',
          }}
        >
          <div className="flex items-start space-x-3">
            <AlertCircle size={16} className="flex-shrink-0 mt-0.5" style={{ color: 'var(--medium)' }} />
            <div className="text-sm" style={{ color: 'var(--text-secondary)' }}>
              <p className="font-medium mb-1" style={{ color: 'var(--medium)' }}>Legal Disclaimer</p>
              <p>
                Only scan websites you own or have explicit permission to test. Unauthorized
                scanning may be illegal in your jurisdiction. You are responsible for ensuring
                compliance with all applicable laws.
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
