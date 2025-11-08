'use client';

import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { CheckCircle, XCircle, AlertCircle, Info, X } from 'lucide-react';

export type ToastType = 'success' | 'error' | 'warning' | 'info';

export interface Toast {
  id: string;
  type: ToastType;
  title: string;
  message?: string;
  duration?: number;
}

interface ToastProps {
  toast: Toast;
  onClose: (id: string) => void;
}

const icons = {
  success: CheckCircle,
  error: XCircle,
  warning: AlertCircle,
  info: Info,
};

const colors = {
  success: {
    bg: '#00FF88',
    bgDark: '#0A1A12',
    border: 'var(--accent)',
    text: 'var(--accent)',
    icon: 'var(--accent)',
  },
  error: {
    bg: '#FF3B3B',
    bgDark: '#1A0A0A',
    border: 'var(--critical)',
    text: 'var(--critical)',
    icon: 'var(--critical)',
  },
  warning: {
    bg: '#FFD700',
    bgDark: '#1A1A0A',
    border: 'var(--medium)',
    text: 'var(--medium)',
    icon: 'var(--medium)',
  },
  info: {
    bg: '#4A9EFF',
    bgDark: '#0A1419',
    border: 'var(--low)',
    text: 'var(--low)',
    icon: 'var(--low)',
  },
};

export function ToastItem({ toast, onClose }: ToastProps) {
  const Icon = icons[toast.type];
  const colorScheme = colors[toast.type];
  const [isVisible, setIsVisible] = useState(false);
  const [isExiting, setIsExiting] = useState(false);

  useEffect(() => {
    // Trigger slide in animation
    requestAnimationFrame(() => {
      setIsVisible(true);
    });

    const duration = toast.duration || 5000;
    const timer = setTimeout(() => {
      setIsExiting(true);
      setTimeout(() => onClose(toast.id), 150);
    }, duration);

    return () => clearTimeout(timer);
  }, [toast.id, toast.duration, onClose]);

  return (
    <div
      className="flex items-start space-x-2 p-2.5 rounded border min-w-[260px] max-w-sm shadow-lg"
      style={{
        background: colorScheme.bgDark,
        borderColor: colorScheme.border,
        borderWidth: '2px',
        transform: isExiting
          ? 'translateY(-100px)'
          : isVisible
            ? 'translateX(0)'
            : 'translateX(400px)',
        opacity: isExiting ? 0 : 1,
        transition: isExiting
          ? 'transform 0.15s ease-in, opacity 0.15s ease-in'
          : 'transform 0.3s ease-out, opacity 0.3s ease-out',
      }}
    >
      <Icon size={14} className="flex-shrink-0 mt-0.5" style={{ color: colorScheme.icon }} />

      <div className="flex-1 min-w-0">
        <p className="font-medium text-sm" style={{ color: colorScheme.text }}>{toast.title}</p>
        {toast.message && (
          <p className="text-xs mt-1" style={{ color: 'var(--text-secondary)' }}>{toast.message}</p>
        )}
      </div>

      <button
        onClick={() => {
          setIsExiting(true);
          setTimeout(() => onClose(toast.id), 150);
        }}
        className="flex-shrink-0 hover:opacity-70 transition-opacity"
        style={{ color: 'var(--text-tertiary)' }}
      >
        <X size={12} />
      </button>
    </div>
  );
}

interface ToastContainerProps {
  toasts: Toast[];
  onClose: (id: string) => void;
}

export function ToastContainer({ toasts, onClose }: ToastContainerProps) {
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  if (!mounted) return null;

  return createPortal(
    <div
      className="fixed top-4 right-4 flex flex-col space-y-2"
      style={{ zIndex: 2147483647 }}
    >
      {toasts.map((toast) => (
        <div key={toast.id}>
          <ToastItem toast={toast} onClose={onClose} />
        </div>
      ))}
    </div>,
    document.body
  );
}
