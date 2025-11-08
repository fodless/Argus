'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { Terminal, Plus } from 'lucide-react';

export default function Navigation() {
  const pathname = usePathname();

  const isActive = (path: string) => {
    if (path === '/') return pathname === '/';
    return pathname.startsWith(path);
  };

  return (
    <nav className="border-b" style={{ borderColor: 'var(--border)', background: 'var(--bg-primary)' }}>
      <div className="max-w-[1400px] mx-auto px-6">
        <div className="flex items-center justify-between h-14">
          {/* Logo */}
          <Link href="/" className="flex items-center space-x-2 font-mono hover:opacity-70 transition-opacity">
            <Terminal size={18} style={{ color: 'var(--accent)' }} />
            <span className="font-semibold tracking-tight" style={{ color: 'var(--text-primary)' }}>
              ARGUS
            </span>
            <span className="text-xs" style={{ color: 'var(--text-tertiary)' }}>
              v1.0
            </span>
          </Link>

          {/* Navigation Links */}
          <div className="flex items-center space-x-1">
            <Link href="/">
              <div
                className={`px-3 py-1.5 text-sm transition-colors ${
                  isActive('/') && pathname === '/'
                    ? 'text-[var(--accent)]'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                Dashboard
              </div>
            </Link>

            <Link href="/scans">
              <div
                className={`px-3 py-1.5 text-sm transition-colors ${
                  isActive('/scans')
                    ? 'text-[var(--accent)]'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                Scans
              </div>
            </Link>

            <div className="w-px h-4 mx-2" style={{ background: 'var(--border)' }} />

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
        </div>
      </div>
    </nav>
  );
}
