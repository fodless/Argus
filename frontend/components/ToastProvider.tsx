'use client';

import { useToast } from '@/lib/toast';
import { ToastContainer } from '@/components/Toast';

export default function ToastProvider() {
  const toasts = useToast((state) => state.toasts);
  const removeToast = useToast((state) => state.removeToast);

  return <ToastContainer toasts={toasts} onClose={removeToast} />;
}
