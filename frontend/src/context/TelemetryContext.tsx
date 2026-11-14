import React, { createContext, useContext, useState, ReactNode } from 'react';
import { useTelemetryFeed } from '../deck/services/useTelemetryFeed';

type TelemetryFeedReturn = ReturnType<typeof useTelemetryFeed>;

export interface TelemetryContextType extends TelemetryFeedReturn {
  activeCyberChefInput: string;
  setActiveCyberChefInput: (input: string) => void;
  showDetonateModal: boolean;
  setShowDetonateModal: React.Dispatch<React.SetStateAction<boolean>>;
  showHotkeyHelpModal: boolean;
  setShowHotkeyHelpModal: React.Dispatch<React.SetStateAction<boolean>>;
  sendPayloadToCyberChef: (payload: string) => void;
  detonateModalInitialTab: 'file' | 'url';
  setDetonateModalInitialTab: (tab: 'file' | 'url') => void;
  selectedProcessName: string | null;
  setSelectedProcessName: (name: string | null) => void;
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
  const [detonateModalInitialTab, setDetonateModalInitialTab] = useState<'file' | 'url'>('file');
  const [selectedProcessName, setSelectedProcessName] = useState<string | null>(null);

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
