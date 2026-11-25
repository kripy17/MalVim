import { useEffect } from 'react';

export interface UseTacticalHotkeysOptions {
  onSetLayout: (mode: 'split' | 'max_vm' | 'max_data') => void;
  onTogglePause: () => void;
  onOpenTerminateModal: () => void;
  onSendToCyberChef: () => void;
  onNextEvent?: () => void;
  onPrevEvent?: () => void;
  onToggleHelpModal: () => void;
  enabled?: boolean;
}

/**
 * Tactical Vim Keybindings Hook for OpenWare SOC Workbench.
 *
 * Provides high-tempo keyboard controls while strictly suspending
 * interception when the analyst is editing input fields or interacting
 * with the live guest VNC canvas.
 */
export function useTacticalHotkeys({
  onSetLayout,
  onTogglePause,
  onOpenTerminateModal,
  onSendToCyberChef,
  onNextEvent,
  onPrevEvent,
  onToggleHelpModal,
  enabled = true,
}: UseTacticalHotkeysOptions) {
  useEffect(() => {
    if (!enabled) return;

    const handleKeyDown = (e: KeyboardEvent) => {
      // 1. Strict safety guards: ignore keystrokes when typing or inside noVNC canvas
      const target = e.target as HTMLElement | null;
      const isEditing =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        Boolean(target?.isContentEditable) ||
        Boolean(target?.closest?.('#vnc-canvas, .novnc-canvas, [data-novnc], canvas, .noVNC_canvas'));

      if (isEditing) return; // Do not intercept typing or guest VM keystrokes!

      // Do not hijack browser system shortcuts (Ctrl+C, Cmd+R, Alt+Tab, etc.)
      if (e.ctrlKey || e.metaKey || e.altKey) return;

      switch (e.key) {
        case '1':
          e.preventDefault();
          onSetLayout('split');
          break;
        case '2':
          e.preventDefault();
          onSetLayout('max_vm');
          break;
        case '3':
          e.preventDefault();
          onSetLayout('max_data');
          break;
        case ' ': // Space: Toggle Pause / Resume
          e.preventDefault();
          onTogglePause();
          break;
        case 'x':
        case 'X':
          e.preventDefault();
          onOpenTerminateModal();
          break;
        case 'c':
        case 'C':
          e.preventDefault();
          onSendToCyberChef();
          break;
        case 'j':
        case 'J':
        case 'ArrowDown':
          e.preventDefault();
          onNextEvent?.();
          break;
        case 'k':
        case 'K':
        case 'ArrowUp':
          e.preventDefault();
          onPrevEvent?.();
          break;
        case '?':
          e.preventDefault();
          onToggleHelpModal();
          break;
        default:
          break;
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [
    enabled,
    onSetLayout,
    onTogglePause,
    onOpenTerminateModal,
    onSendToCyberChef,
    onNextEvent,
    onPrevEvent,
    onToggleHelpModal,
  ]);
}
