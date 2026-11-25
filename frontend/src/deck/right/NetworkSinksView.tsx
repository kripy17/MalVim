import React from 'react';
import { NetworkSinkEntry } from '../../types/telemetry';
import { NetworkTrafficDeck } from '../middle/NetworkTrafficDeck';

export interface NetworkSinksViewProps {
  sinks: NetworkSinkEntry[];
  sessionId?: string;
  selectedPid?: number | null;
  onClearPidFilter?: () => void;
}

/**
 * NetworkSinksView - High-tempo interactive network forensics deck
 * with protocol filters (ALL, DNS, HTTP, HTTPS, TLS, TCP, UDP),
 * full-text search, live PCAP streaming, and Wireshark sslkeylog.txt export.
 */
export const NetworkSinksView: React.FC<NetworkSinksViewProps> = (props) => {
  return <NetworkTrafficDeck {...props} />;
};
