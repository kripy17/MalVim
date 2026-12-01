import React, { createContext, useContext, useState, useCallback, ReactNode } from 'react';
import { useTelemetryFeed } from '../deck/services/useTelemetryFeed';
import { ToastItem, ToastType } from '../components/common/ToastContainer';

type TelemetryFeedReturn = ReturnType<typeof useTelemetryFeed>;

export interface TelemetryContextType extends TelemetryFeedReturn {
  activeCyberChefInput: string;
  setActiveCyberChefInput: (input: string) => void;
  showDetonateModal: boolean;
  setShowDetonateModal: React.Dispatch<React.SetStateAction<boolean>>;
  showHotkeyHelpModal: boolean;
  setShowHotkeyHelpModal: React.Dispatch<React.SetStateAction<boolean>>;
  sendPayloadToCyberChef: (payload: string) => void;
  detonateModalInitialTab: 'file' | 'url' | 'clean_vm';
  setDetonateModalInitialTab: (tab: 'file' | 'url' | 'clean_vm') => void;
  selectedProcessName: string | null;
  setSelectedProcessName: (name: string | null) => void;
  stagedSampleFile: File | null;
  setStagedSampleFile: (file: File | null) => void;
  // Unified Global Toast Notification System
  toasts: ToastItem[];
  showToast: (message: string, type?: ToastType, durationMs?: number) => void;
  dismissToast: (id: string) => void;
}

const TelemetryContext = createContext<TelemetryContextType | null>(null);

export interface TelemetryProviderProps {
  children: ReactNode;
  initialSessionId?: string;
}

export const TelemetryProvider: React.FC<TelemetryProviderProps> = ({
  children,
  initialSessionId,
}) => {
  const telemetry = useTelemetryFeed(initialSessionId);
  const [activeCyberChefInput, setActiveCyberChefInput] = useState<string>('');
  const [showDetonateModal, setShowDetonateModal] = useState<boolean>(false);
  const [showHotkeyHelpModal, setShowHotkeyHelpModal] = useState<boolean>(false);
  const [detonateModalInitialTab, setDetonateModalInitialTab] = useState<'file' | 'url' | 'clean_vm'>('file');
  const [selectedProcessName, setSelectedProcessName] = useState<string | null>(null);
  const [stagedSampleFile, setStagedSampleFile] = useState<File | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const showToast = useCallback(
    (message: string, type: ToastType = 'info', durationMs: number = 3000) => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      const newToast: ToastItem = {
        id,
        message,
        type,
        durationMs,
        createdAt: Date.now(),
      };
      setToasts((prev) => [...prev.slice(-4), newToast]);
      setTimeout(() => {
        dismissToast(id);
      }, durationMs);
    },
    [dismissToast]
  );

  const sendPayloadToCyberChef = (payload: string) => {
    setActiveCyberChefInput(payload);
  };

  const value: TelemetryContextType = {
    ...telemetry,
    activeCyberChefInput,
    setActiveCyberChefInput,
    showDetonateModal,
    setShowDetonateModal,
    showHotkeyHelpModal,
    setShowHotkeyHelpModal,
    sendPayloadToCyberChef,
    detonateModalInitialTab,
    setDetonateModalInitialTab,
    selectedProcessName,
    setSelectedProcessName,
    stagedSampleFile,
    setStagedSampleFile,
    toasts,
    showToast,
    dismissToast,
  };

  return (
    <TelemetryContext.Provider value={value}>
      {children}
    </TelemetryContext.Provider>
  );
};

export function useTelemetryContext(): TelemetryContextType {
  const ctx = useContext(TelemetryContext);
  if (!ctx) {
    throw new Error('useTelemetryContext must be used within a TelemetryProvider');
  }
  return ctx;
}
