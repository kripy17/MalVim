import { useState, useEffect, useCallback } from 'react';

export interface BackendHealthState {
  isHealthy: boolean;
  isChecking: boolean;
  error: string | null;
  retry: () => Promise<void>;
}

export function useBackendHealth(pollIntervalMs = 5000): BackendHealthState {
  const [isHealthy, setIsHealthy] = useState<boolean>(true);
  const [isChecking, setIsChecking] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const checkHealth = useCallback(async () => {
    setIsChecking(true);
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3000);

      const res = await fetch('/api/health', {
        method: 'GET',
        signal: controller.signal,
        headers: { Accept: 'application/json' },
      }).catch(async () => {
        // Fallback to /health directly
        return fetch('/health', {
          method: 'GET',
          signal: controller.signal,
          headers: { Accept: 'application/json' },
        });
      });

      clearTimeout(timeoutId);

      if (res && res.ok) {
        setIsHealthy(true);
        setError(null);
      } else {
        setIsHealthy(false);
        const data = await res?.json().catch(() => null);
        setError(
          data?.detail ||
          `Backend returned HTTP ${res?.status || '503'} — Gateway offline on 127.0.0.1:8000`
        );
      }
    } catch (err: any) {
      setIsHealthy(false);
      setError(
        err?.message?.includes('abort')
          ? 'Health check timed out (127.0.0.1:8000 unreachable)'
          : 'Cannot connect to OpenWare backend (127.0.0.1:8000 offline)'
      );
    } finally {
      setIsChecking(false);
    }
  }, []);

  // Initial check on mount
  useEffect(() => {
    checkHealth();
  }, [checkHealth]);

  // Adaptive polling interval: 5s when healthy, 15s backoff when offline
  useEffect(() => {
    const currentInterval = isHealthy ? pollIntervalMs : Math.max(pollIntervalMs, 15000);
    const interval = setInterval(checkHealth, currentInterval);
    return () => clearInterval(interval);
  }, [checkHealth, isHealthy, pollIntervalMs]);

  return { isHealthy, isChecking, error, retry: checkHealth };
}
