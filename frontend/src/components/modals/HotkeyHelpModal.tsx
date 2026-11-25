import React from 'react';
import { KeybindingsHelpModal } from '../../deck/hotkeys/KeybindingsHelpModal';

export interface HotkeyHelpModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const HotkeyHelpModal: React.FC<HotkeyHelpModalProps> = ({ isOpen, onClose }) => {
  return <KeybindingsHelpModal isOpen={isOpen} onClose={onClose} />;
};
