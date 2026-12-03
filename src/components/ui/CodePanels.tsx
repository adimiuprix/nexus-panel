import { useState, type ReactNode } from 'react';
import { ActionButton } from './ActionButton';
import { PanelCard } from './PanelCard';

export interface CodeEditorPanelProps {
  title: ReactNode;
  subtitle?: ReactNode;
  value: string;
  onChange: (value: string) => void;
  ariaLabel: string;
  rows?: number;
  saveLabel?: string;
  onSave: () => void;
  onClose?: () => void;
  closeLabel?: string;
  error?: string | null;
  successMessage?: string | null;
  footerLeft?: ReactNode;
}

export function CodeEditorPanel({
  title,
  subtitle,
  value,
  onChange,
  ariaLabel,
  rows = 12,
  saveLabel = 'Save',
  onSave,
  onClose,
  closeLabel = 'Close',
  error,
  successMessage,
  footerLeft,
}: CodeEditorPanelProps) {
  return (
    <PanelCard
      title={title}
      subtitle={subtitle}
      headerAction={
        <div className="flex items-center gap-2">
          {onClose && (
            <ActionButton variant="secondary" size="xs" onClick={onClose}>
              {closeLabel}
            </ActionButton>
          )}
          {!footerLeft && (
            <ActionButton variant="primary" size="sm" onClick={onSave}>
              {saveLabel}
            </ActionButton>
          )}
        </div>
      }
      className="space-y-3"
    >
      <textarea
        rows={rows}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-label={ariaLabel}
        className="w-full p-3.5 text-xs font-mono rounded-xl border border-stone-200 dark:border-white/[0.1] bg-[#0B0B0C] text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40"
      />

      {error && (
        <p role="alert" className="text-xs text-red-600 dark:text-red-400">
          {error}
        </p>
      )}
      {successMessage && (
        <p role="status" className="text-xs text-emerald-700 dark:text-emerald-400">
          {successMessage}
        </p>
      )}

      {footerLeft && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-stone-200 dark:border-white/[0.08]">
          <div>{footerLeft}</div>
          <ActionButton variant="primary" size="sm" onClick={onSave}>
            {saveLabel}
          </ActionButton>
        </div>
      )}
    </PanelCard>
  );
}

export interface LogViewerPanelProps {
  title: ReactNode;
  subtitle?: ReactNode;
  content: string;
  onClose?: () => void;
  footer?: ReactNode;
}

export function LogViewerPanel({
  title,
  subtitle,
  content,
  onClose,
  footer,
}: LogViewerPanelProps) {
  return (
    <PanelCard
      title={title}
      subtitle={subtitle}
      headerAction={
        onClose ? (
          <ActionButton variant="ghost" size="xs" onClick={onClose}>
            Close
          </ActionButton>
        ) : undefined
      }
      className="space-y-3"
    >
      <pre className="p-3.5 rounded-xl bg-[#0B0B0C] border border-white/[0.06] text-[#F3F1EE] text-xs font-mono overflow-x-auto leading-relaxed">
        {content}
      </pre>
      {footer}
    </PanelCard>
  );
}

export interface CopyableSnippetProps {
  code: string;
  className?: string;
}

export function CopyableSnippet({ code, className = '' }: CopyableSnippetProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API unavailable in restricted contexts
    }
  };

  return (
    <div className={`relative group ${className}`}>
      <pre className="p-3 pr-20 rounded-xl bg-[#0B0B0C] border border-white/[0.08] text-[#F3F1EE] text-xs font-mono overflow-x-auto">
        {code}
      </pre>
      <div className="absolute right-2 top-2">
        <ActionButton
          variant="secondary"
          size="xs"
          icon={copied ? 'check' : 'copy'}
          onClick={handleCopy}
          aria-label="Copy snippet"
          className="!bg-[#1B1B1E] !border-white/[0.12] !text-[#F3F1EE] hover:!bg-[#26262A]"
        >
          {copied ? 'Copied' : 'Copy'}
        </ActionButton>
      </div>
    </div>
  );
}
