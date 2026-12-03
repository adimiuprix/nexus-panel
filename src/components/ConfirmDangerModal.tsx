import { useState } from 'react';
import { FaIcon } from './FaIcon';

interface ConfirmDangerModalProps {
  open: boolean;
  title: string;
  targetName: string;
  serverName?: string;
  impactDescription: string;
  confirmWord?: string;
  confirmLabel?: string;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ConfirmDangerModal({
  open,
  title,
  targetName,
  serverName,
  impactDescription,
  confirmWord,
  confirmLabel = 'Confirm Action',
  onCancel,
  onConfirm,
}: ConfirmDangerModalProps) {
  const [typed, setTyped] = useState('');

  if (!open) return null;

  const needsTypedMatch = Boolean(confirmWord);
  const canProceed = !needsTypedMatch || typed.trim() === confirmWord;

  const handleConfirm = () => {
    if (!canProceed) return;
    setTyped('');
    onConfirm();
  };

  const handleCancel = () => {
    setTyped('');
    onCancel();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="danger-modal-title"
    >
      <div className="w-full max-w-md rounded-2xl border border-stone-200 dark:border-white/[0.1] bg-white dark:bg-[#151517] p-6 shadow-xl">
        <div className="flex items-start gap-3">
          <div className="w-10 h-10 rounded-xl bg-red-50 dark:bg-red-950/60 text-red-600 dark:text-red-400 flex items-center justify-center shrink-0">
            <FaIcon icon="triangle-exclamation" className="w-5 h-5" />
          </div>
          <div className="min-w-0 flex-1">
            <h3 id="danger-modal-title" className="text-base font-semibold text-stone-900 dark:text-[#F3F1EE]">
              {title}
            </h3>
            <p className="text-xs text-stone-500 dark:text-[#8E8D8A] mt-1">
              Target resource: <span className="font-mono font-medium text-stone-800 dark:text-[#F3F1EE]">{targetName}</span>
              {serverName ? ` · Server: ${serverName}` : ''}
            </p>
          </div>
        </div>

        <p className="mt-4 text-sm text-stone-600 dark:text-[#B8B6B2] leading-relaxed bg-stone-50 dark:bg-[#1D1D20] rounded-xl p-3.5 border border-stone-200 dark:border-white/[0.08]">
          {impactDescription}
        </p>

        {needsTypedMatch && confirmWord && (
          <div className="mt-4">
            <label
              htmlFor="danger-confirm-input"
              className="block text-xs font-medium text-stone-700 dark:text-[#B8B6B2] mb-1.5"
            >
              Type <span className="font-mono font-semibold text-red-600 dark:text-red-400">{confirmWord}</span> to proceed:
            </label>
            <input
              id="danger-confirm-input"
              type="text"
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              placeholder={confirmWord}
              className="w-full px-3 py-2 text-sm font-mono rounded-xl border border-stone-300 dark:border-white/[0.1] bg-white dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-red-500/40"
            />
          </div>
        )}

        <div className="mt-6 flex items-center justify-end gap-2.5">
          <button
            type="button"
            onClick={handleCancel}
            className="px-4 py-2 text-sm font-medium rounded-xl border border-stone-200 dark:border-white/[0.1] text-stone-700 dark:text-[#F3F1EE] hover:bg-stone-100 dark:hover:bg-white/[0.06] transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleConfirm}
            disabled={!canProceed}
            className="px-4 py-2 text-sm font-medium rounded-xl bg-red-600 text-white hover:bg-red-700 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
