import React, { useState, useRef } from 'react';
import { Upload, X, ShieldAlert, Cpu, WifiOff, FileCode, Play, AlertCircle } from 'lucide-react';

interface SampleUploadModalProps {
  isOpen: boolean;
  onClose: () => void;
  onDetonateSuccess: (detonationData: any) => void;
}

export const SampleUploadModal: React.FC<SampleUploadModalProps> = ({
  isOpen,
  onClose,
  onDetonateSuccess,
}) => {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [timeoutSec, setTimeoutSec] = useState<number>(120);
  const [enableNetwork, setEnableNetwork] = useState<boolean>(true);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState<boolean>(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  if (!isOpen) return null;

  const handleFileDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      setSelectedFile(e.dataTransfer.files[0]);
      setErrorMessage(null);
    }
  };

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      setSelectedFile(e.target.files[0]);
      setErrorMessage(null);
    }
  };

  const handleSubmit = async () => {
    if (!selectedFile) {
      setErrorMessage('Please select a sample binary or script to detonate.');
      return;
    }

    setIsSubmitting(true);
    setErrorMessage(null);

    const formData = new FormData();
    formData.append('file', selectedFile);
    formData.append('timeout_sec', timeoutSec.toString());
    formData.append('enable_network', enableNetwork ? 'true' : 'false');
    formData.append('ram_mb', '2048');
    formData.append('smp_cores', '2');

    try {
      const resp = await fetch('/api/v1/sessions/detonate', {
        method: 'POST',
        body: formData,
      });

      if (!resp.ok) {
        const errJson = await resp.json().catch(() => ({}));
        throw new Error(errJson.detail || `Detonation failed with status ${resp.status}`);
      }

      const data = await resp.json();
      onDetonateSuccess(data);
      onClose();
    } catch (err: any) {
      setErrorMessage(err.message || 'Failed to submit sample for detonation.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4 animate-in fade-in duration-200">
      <div className="bg-surface border border-subtle rounded-2xl w-full max-w-lg shadow-2xl overflow-hidden flex flex-col">
        {/* Modal Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-subtle bg-elevated">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-indigo-500/10 text-indigo-400 border border-indigo-500/20">
              <Upload className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-primary font-mono">Detonate New Sample</h2>
              <p className="text-xs text-muted font-sans">
                Stage binary into disposable QEMU/KVM copy-on-write sandbox
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-surface text-muted hover:text-primary transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 space-y-5">
          {/* File Dropzone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleFileDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`border-2 border-dashed rounded-xl p-6 text-center cursor-pointer transition-all duration-200 ${
              dragOver
                ? 'border-indigo-400 bg-indigo-500/10'
                : selectedFile
                ? 'border-emerald-500/50 bg-emerald-500/5'
                : 'border-subtle hover:border-slate-500 bg-inset'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={handleFileSelect}
            />

            {selectedFile ? (
              <div className="flex items-center justify-center gap-3">
                <FileCode className="h-8 w-8 text-emerald-400" />
                <div className="text-left font-mono">
                  <div className="font-semibold text-sm text-primary">{selectedFile.name}</div>
                  <div className="text-xs text-muted">
                    {(selectedFile.size / 1024).toFixed(1)} KB • {selectedFile.type || 'Binary / Raw'}
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-2">
                <Upload className="h-8 w-8 text-indigo-400 mx-auto" />
                <div className="text-sm font-medium text-primary">
                  Drag & drop malware sample or <span className="text-indigo-400 underline">browse</span>
                </div>
                <div className="text-xs text-faint font-mono">
                  Supported formats: .elf, .exe, .sh, .bin, .py, .apk
                </div>
              </div>
            )}
          </div>

          {/* Configuration Options */}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-mono text-muted mb-1.5">Countdown Timeout</label>
              <select
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(Number(e.target.value))}
                className="w-full bg-inset border border-subtle rounded-lg px-3 py-2 text-xs font-mono text-primary focus:outline-none focus:border-indigo-500"
              >
                <option value={60}>60 Seconds</option>
                <option value={120}>120 Seconds (Default)</option>
                <option value={180}>180 Seconds</option>
                <option value={300}>300 Seconds (5 min)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-mono text-muted mb-1.5">Network Boundary</label>
              <button
                type="button"
                onClick={() => setEnableNetwork(!enableNetwork)}
                className={`w-full flex items-center justify-between px-3 py-2 rounded-lg border text-xs font-mono transition-colors ${
                  enableNetwork
                    ? 'bg-cyan-950/30 border-cyan-500/30 text-cyan-300'
                    : 'bg-inset border-subtle text-muted'
                }`}
              >
                <span className="flex items-center gap-1.5">
                  <WifiOff className="h-3.5 w-3.5" />
                  {enableNetwork ? 'Simulated Sinks' : 'Network Disabled'}
                </span>
                <span className="text-[10px] px-1.5 py-0.5 rounded bg-surface border border-subtle">
                  {enableNetwork ? 'PCAP ON' : 'OFF'}
                </span>
              </button>
            </div>
          </div>

          {/* Environment Specs Info */}
          <div className="p-3 rounded-lg bg-inset border border-subtle flex items-center justify-between text-xs font-mono text-faint">
            <span className="flex items-center gap-1.5">
              <Cpu className="h-3.5 w-3.5 text-emerald-400" /> KVM Hardware Acceleration
            </span>
            <span>2 vCPU • 2048 MB RAM</span>
          </div>

          {/* Error Message */}
          {errorMessage && (
            <div className="p-3 rounded-lg bg-red-950/40 border border-red-500/40 text-red-400 text-xs flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{errorMessage}</span>
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="flex items-center justify-end gap-3 px-6 py-4 border-t border-subtle bg-elevated">
          <button
            type="button"
            onClick={onClose}
            disabled={isSubmitting}
            className="px-4 py-2 rounded-lg hover:bg-surface text-muted text-xs font-mono transition-colors"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleSubmit}
            disabled={isSubmitting || !selectedFile}
            className={`flex items-center gap-2 px-5 py-2 rounded-lg font-mono text-xs font-bold transition-all shadow-md ${
              isSubmitting || !selectedFile
                ? 'bg-slate-800 text-slate-500 cursor-not-allowed'
                : 'bg-gradient-to-r from-indigo-500 to-cyan-500 hover:from-indigo-600 hover:to-cyan-600 text-white shadow-indigo-500/25'
            }`}
          >
            <Play className="h-3.5 w-3.5" />
            <span>{isSubmitting ? 'Staging & Detonating...' : 'Launch Detonation'}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
