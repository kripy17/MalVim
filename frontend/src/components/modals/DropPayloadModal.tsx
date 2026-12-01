import React, { useState, useEffect, useRef } from 'react';
import { createPortal } from 'react-dom';
import { X, UploadCloud, FileCode, Zap, FolderDown, RefreshCw, AlertCircle } from 'lucide-react';
import { useTelemetryContext } from '../../context/TelemetryContext';

interface DropPayloadModalProps {
  isOpen: boolean;
  onClose: () => void;
  sessionId: string;
  osProfile?: string;
  onDropped?: (data: any) => void;
}

export const DropPayloadModal: React.FC<DropPayloadModalProps> = ({
  isOpen,
  onClose,
  sessionId,
  osProfile = 'linux_alpine',
  onDropped,
}) => {
  const { showToast } = useTelemetryContext();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [destPath, setDestPath] = useState<string>('');
  const [autoExecute, setAutoExecute] = useState<boolean>(true);
  const [dragOver, setDragOver] = useState<boolean>(false);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const isWindows = osProfile.toLowerCase().includes('win');

  const getDefaultDest = (filename: string) =>
    isWindows ? `C:\\Users\\analyst\\Desktop\\${filename}` : `/root/Desktop/${filename}`;

  useEffect(() => {
    if (!isOpen) return;
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !isSubmitting) onClose();
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [isOpen, isSubmitting, onClose]);

  useEffect(() => {
    if (!isOpen) {
      setSelectedFile(null);
      setDestPath('');
      setAutoExecute(true);
      setErrorMessage(null);
    }
  }, [isOpen]);

  if (!isOpen) return null;

  const pickFile = (file: File) => {
    setSelectedFile(file);
    setDestPath(getDefaultDest(file.name));
    setErrorMessage(null);
  };

  const handleSubmit = async () => {
    if (!selectedFile) {
      setErrorMessage('Select a malware sample or script to drop into the guest.');
      return;
    }
    if (!sessionId || sessionId === 'standby') {
      setErrorMessage('Active VM session is required before dropping payloads.');
      return;
    }

    setIsSubmitting(true);
    setErrorMessage(null);

    try {
      const formData = new FormData();
      formData.append('file', selectedFile);
      formData.append('auto_execute', autoExecute ? 'true' : 'false');
      if (destPath.trim()) {
        formData.append('dest_path', destPath.trim());
      }

      const res = await fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/drop`, {
        method: 'POST',
        body: formData,
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `Drop failed with status ${res.status}`);
      }

      const data = await res.json();
      const targetPath = data.dest_path || data.path || destPath || getDefaultDest(selectedFile.name);
      showToast(
        autoExecute
          ? `Dropped & detonated ${selectedFile.name} at ${targetPath}`
          : `Staged ${selectedFile.name} at ${targetPath}`,
        'success',
        4500
      );
      onDropped?.(data);
      onClose();
    } catch (err: any) {
      setErrorMessage(err?.message || 'Failed to inject payload into guest VM.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      onClick={() => !isSubmitting && onClose()}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150 select-none"
    >
      <div
        id="modal-drop-payload"
        onClick={(e) => e.stopPropagation()}
        className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-lg shadow-2xl shadow-cyan-950/40 overflow-hidden flex flex-col animate-in zoom-in-95 duration-150 font-sans text-slate-200"
      >
        {/* Header */}
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800/80 bg-slate-950/80">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/25">
              <UploadCloud className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-slate-100 font-mono uppercase tracking-tight">
                Drop / Run Sample in Live VM
              </h2>
              <p className="text-[11px] text-slate-400 font-mono">
                VirtIO Serial Injection → {sessionId} ({osProfile})
              </p>
            </div>
          </div>
          <button
            type="button"
            id="btn-close-drop-payload"
            onClick={onClose}
            disabled={isSubmitting}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/80 transition-colors cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 space-y-4">
          {/* File Dropzone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              if (e.dataTransfer.files?.[0]) {
                pickFile(e.dataTransfer.files[0]);
              }
            }}
            onClick={() => fileInputRef.current?.click()}
            className={`border-2 border-dashed rounded-xl p-5 text-center cursor-pointer transition-all ${
              dragOver
                ? 'border-cyan-400 bg-cyan-500/10'
                : selectedFile
                ? 'border-emerald-500/60 bg-emerald-500/10'
                : 'border-slate-700/80 hover:border-cyan-400/60 bg-slate-950/50'
            }`}
          >
            <input
              id="input-drop-payload-file"
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.[0]) {
                  pickFile(e.target.files[0]);
                }
              }}
            />
            {selectedFile ? (
              <div className="flex items-center justify-center gap-3">
                <FileCode className="h-7 w-7 text-emerald-400 shrink-0" />
                <div className="text-left font-mono min-w-0">
                  <div className="text-xs font-bold text-white truncate">{selectedFile.name}</div>
                  <div className="text-[11px] text-emerald-400">
                    {(selectedFile.size / 1024).toFixed(1)} KB • Ready for guest injection
                  </div>
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-center gap-1.5 py-1">
                <UploadCloud className="h-7 w-7 text-slate-400" />
                <div className="text-xs text-slate-200 font-medium">
                  Drag &amp; drop payload or <span className="text-cyan-400 underline">browse</span>
                </div>
                <div className="text-[10px] text-slate-500 font-mono">
                  Delivered directly over VirtIO serial without VM reboot
                </div>
              </div>
            )}
          </div>

          {/* Destination Path */}
          <div>
            <label className="block text-[10px] font-mono text-slate-400 uppercase font-bold mb-1.5">
              Guest Destination Path (Optional)
            </label>
            <input
              id="input-drop-dest-path"
              type="text"
              value={destPath}
              onChange={(e) => setDestPath(e.target.value)}
              placeholder={
                isWindows ? 'C:\\Users\\analyst\\Desktop\\payload.exe' : '/root/Desktop/payload.sh'
              }
              className="w-full bg-slate-950 border border-slate-700/80 rounded-xl px-3 py-2 text-xs font-mono text-cyan-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Execution Mode Toggle */}
          <div>
            <label className="block text-[10px] font-mono text-slate-400 uppercase font-bold mb-1.5">
              Injection Action
            </label>
            <div className="grid grid-cols-2 gap-2 font-mono text-xs">
              <button
                id="btn-drop-mode-stage"
                type="button"
                onClick={() => setAutoExecute(false)}
                className={`p-2.5 rounded-xl border text-left transition-all cursor-pointer ${
                  !autoExecute
                    ? 'bg-cyan-950/60 border-cyan-500 text-cyan-200 shadow-sm'
                    : 'bg-slate-950/60 border-slate-800 text-slate-400 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center gap-1.5 font-bold mb-0.5">
                  <FolderDown className="h-3.5 w-3.5 text-cyan-400" />
                  <span>📥 Drop Only</span>
                </div>
                <div className="text-[10px] text-slate-400 font-sans">Stage file on guest disk</div>
              </button>

              <button
                id="btn-drop-mode-detonate"
                type="button"
                onClick={() => setAutoExecute(true)}
                className={`p-2.5 rounded-xl border text-left transition-all cursor-pointer ${
                  autoExecute
                    ? 'bg-emerald-950/60 border-emerald-500 text-emerald-200 shadow-sm'
                    : 'bg-slate-950/60 border-slate-800 text-slate-400 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center gap-1.5 font-bold mb-0.5">
                  <Zap className="h-3.5 w-3.5 text-emerald-400" />
                  <span>⚡ Drop &amp; Detonate Now</span>
                </div>
                <div className="text-[10px] text-slate-400 font-sans">
                  Execute &amp; promote telemetry
                </div>
              </button>
            </div>
          </div>

          {errorMessage && (
            <div className="p-2.5 rounded-lg bg-red-950/40 border border-red-500/40 text-red-400 text-xs flex items-center gap-2 font-mono">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{errorMessage}</span>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2 px-5 py-3.5 border-t border-slate-800/80 bg-slate-950/80">
          <button
            type="button"
            onClick={onClose}
            disabled={isSubmitting}
            className="px-3.5 py-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-slate-200 text-xs font-mono cursor-pointer transition-colors"
          >
            Cancel
          </button>
          <button
            id="btn-submit-drop-payload"
            type="button"
            onClick={handleSubmit}
            disabled={isSubmitting || !selectedFile}
            className={`flex items-center gap-2 px-4 py-1.5 rounded-xl font-mono text-xs font-bold transition-all ${
              isSubmitting || !selectedFile
                ? 'bg-slate-800 text-slate-500 cursor-not-allowed'
                : 'bg-gradient-to-r from-emerald-600 to-cyan-600 hover:from-emerald-500 hover:to-cyan-500 text-white shadow-lg shadow-cyan-950/40 cursor-pointer'
            }`}
          >
            {isSubmitting ? (
              <>
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                <span>Injecting...</span>
              </>
            ) : (
              <span>{autoExecute ? 'Drop & Detonate' : 'Stage Payload'}</span>
            )}
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};
