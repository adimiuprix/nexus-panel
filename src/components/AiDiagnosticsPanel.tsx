import { useState } from 'react';
import { runDiagnosticsApi } from '../api/nexusApi';
import { FaIcon } from './FaIcon';
import { ActionButton, BannerAlert, PanelCard } from './ui';

interface AiDiagnosticsPanelProps {
  serverId: string;
  serverName: string;
  focus: 'infrastructure_root_cause' | 'security_hardening' | 'webserver_tuning';
  presetPrompts: string[];
}

export function AiDiagnosticsPanel({
  serverId,
  serverName,
  focus,
  presetPrompts,
}: AiDiagnosticsPanelProps) {
  const [question, setQuestion] = useState(presetPrompts[0] ?? '');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runDiagnosis = async (customPrompt?: string) => {
    const query = (customPrompt ?? question).trim();
    if (!query) return;
    setLoading(true);
    setError(null);
    setResult(null);

    const res = await runDiagnosticsApi(serverId, query, focus);
    if (res.error || !res.analysis) {
      setError(res.error || 'Failed to run diagnostics.');
    } else {
      setResult(res.analysis);
    }
    setLoading(false);
  };

  return (
    <PanelCard>
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-xl bg-[#EA4C18]/15 text-[#EA4C18] flex items-center justify-center shrink-0">
            <FaIcon icon="brain" className="w-4 h-4" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-stone-900 dark:text-[#F3F1EE]">
              Deep Infrastructure Diagnostics
            </h3>
            <p className="text-xs text-stone-500 dark:text-[#8E8D8A]">
              Target: {serverName} · Root-Cause Reasoning Mode
            </p>
          </div>
        </div>
      </div>

      <div className="flex flex-wrap gap-2 mb-3">
        {presetPrompts.map((p) => (
          <ActionButton
            key={p}
            variant="secondary"
            size="xs"
            onClick={() => {
              setQuestion(p);
              runDiagnosis(p);
            }}
            className="text-left !whitespace-normal"
          >
            {p}
          </ActionButton>
        ))}
      </div>

      <div className="flex flex-col sm:flex-row gap-2">
        <input
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Describe a bottleneck, log anomaly, or hardening goal..."
          aria-label="Diagnostic query"
          className="flex-1 px-3.5 py-2 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40 focus:border-[#EA4C18]"
        />
        <ActionButton
          variant="primary"
          size="md"
          pill
          icon={loading ? 'rotate' : 'bolt'}
          iconSpin={loading}
          onClick={() => runDiagnosis()}
          disabled={loading || !question.trim()}
        >
          {loading ? 'Analyzing...' : 'Run Deep Analysis'}
        </ActionButton>
      </div>

      {error && (
        <BannerAlert tone="warning" title="Diagnostics Unavailable" className="mt-4">
          {error}
        </BannerAlert>
      )}

      {result && (
        <div className="mt-4 rounded-xl border border-stone-200 dark:border-white/[0.08] bg-stone-50 dark:bg-[#0E0E10] p-4">
          <pre className="whitespace-pre-wrap text-xs leading-relaxed font-sans text-stone-800 dark:text-[#F3F1EE]">
            {result}
          </pre>
        </div>
      )}
    </PanelCard>
  );
}
