import { useEffect, useState, type FormEvent } from 'react';
import { loginApi, setupInitialAdminApi } from '../api/nexusApi';
import type { UserAccount } from '../types/nexus';
import { FaIcon } from './FaIcon';

interface LoginViewProps {
  authLoading?: boolean;
  setupRequired?: boolean;
  envPasscodeConfigured?: boolean;
  defaultEmail?: string;
  onAuthenticated: (user: UserAccount, token: string) => Promise<void> | void;
}

export function LoginView({
  authLoading = false,
  setupRequired = false,
  envPasscodeConfigured = false,
  defaultEmail = 'admin@nexuspanel.io',
  onAuthenticated,
}: LoginViewProps) {
  const [email, setEmail] = useState(defaultEmail);
  const [emailEdited, setEmailEdited] = useState(false);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [twoFactorCode, setTwoFactorCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (defaultEmail && !emailEdited) {
      setEmail(defaultEmail);
    }
  }, [defaultEmail, emailEdited]);

  const isFirstRunSetup = setupRequired && !envPasscodeConfigured;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (isFirstRunSetup) {
      if (password.length < 8) {
        setError('Administrator password must be at least 8 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Password confirmation does not match.');
        return;
      }
      setSubmitting(true);
      try {
        const result = await setupInitialAdminApi({ email, password });
        if (result.error || !result.user || !result.token) {
          setError(result.error || 'Initial setup failed.');
          return;
        }
        await onAuthenticated(result.user, result.token);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Initial setup failed.');
      } finally {
        setSubmitting(false);
      }
      return;
    }

    setSubmitting(true);
    try {
      const result = await loginApi({ email, password, twoFactorCode });
      if (result.error || !result.user || !result.token) {
        setError(result.error || 'Authentication failed.');
        return;
      }
      await onAuthenticated(result.user, result.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#F7F6F3] dark:bg-[#0C0C0D] px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-stone-200 dark:border-white/[0.08] bg-white dark:bg-[#151517] p-8 shadow-sm">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-xl bg-[#EA4C18] text-white flex items-center justify-center shadow-xs">
            <FaIcon icon="server" className="w-5 h-5" />
          </div>
          <div>
            <h1 className="font-display text-xl font-bold tracking-tight text-stone-900 dark:text-[#F3F1EE]">
              NEXUS Panel
            </h1>
            <p className="text-xs text-stone-500 dark:text-[#8E8D8A]">
              {isFirstRunSetup
                ? 'First-Run Administrator Setup'
                : 'Self-Hosted VPS Control Panel'}
            </p>
          </div>
        </div>

        {authLoading ? (
          <div className="py-10 text-center text-xs text-stone-500 dark:text-[#8E8D8A]">
            Checking VPS panel security status...
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            {isFirstRunSetup && (
              <div className="rounded-xl border border-[#EA4C18]/30 bg-[#EA4C18]/8 px-3.5 py-2.5 text-xs text-stone-700 dark:text-[#D5D3CE]">
                Set your initial Super Administrator password to lock and initialize this self-hosted VPS panel.
              </div>
            )}

            <div>
              <label
                htmlFor="login-email"
                className="block text-xs font-medium text-stone-700 dark:text-[#B8B6B2] mb-1.5"
              >
                Administrator Email
              </label>
              <input
                id="login-email"
                type="email"
                required
                value={email}
                onChange={(e) => {
                  setEmailEdited(true);
                  setEmail(e.target.value);
                }}
                className="w-full px-3.5 py-2.5 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40 focus:border-[#EA4C18]"
              />
            </div>

            <div>
              <label
                htmlFor="login-password"
                className="block text-xs font-medium text-stone-700 dark:text-[#B8B6B2] mb-1.5"
              >
                {isFirstRunSetup ? 'Create Password (min. 8 characters)' : 'Password'}
              </label>
              <input
                id="login-password"
                type="password"
                required
                autoComplete={isFirstRunSetup ? 'new-password' : 'current-password'}
                placeholder={isFirstRunSetup ? 'Minimum 8 characters' : 'Enter administrator password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3.5 py-2.5 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40 focus:border-[#EA4C18]"
              />
            </div>

            {isFirstRunSetup ? (
              <div>
                <label
                  htmlFor="login-confirm-password"
                  className="block text-xs font-medium text-stone-700 dark:text-[#B8B6B2] mb-1.5"
                >
                  Confirm Password
                </label>
                <input
                  id="login-confirm-password"
                  type="password"
                  required
                  autoComplete="new-password"
                  placeholder="Re-enter password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full px-3.5 py-2.5 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40 focus:border-[#EA4C18]"
                />
              </div>
            ) : (
              <div>
                <label
                  htmlFor="login-2fa"
                  className="block text-xs font-medium text-stone-700 dark:text-[#B8B6B2] mb-1.5"
                >
                  Two-Factor Code (if enabled)
                </label>
                <input
                  id="login-2fa"
                  type="text"
                  inputMode="numeric"
                  placeholder="6-digit TOTP code"
                  value={twoFactorCode}
                  onChange={(e) => setTwoFactorCode(e.target.value)}
                  className="w-full px-3.5 py-2.5 text-sm font-mono rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40 focus:border-[#EA4C18]"
                />
              </div>
            )}

            {error && (
              <p role="alert" className="text-xs text-red-600 dark:text-red-400">
                {error}
              </p>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 px-4 text-sm font-semibold rounded-full bg-[#EA4C18] hover:bg-[#D43F0E] text-white transition-colors cursor-pointer disabled:opacity-50"
            >
              {submitting
                ? isFirstRunSetup
                  ? 'Initializing...'
                  : 'Authenticating...'
                : isFirstRunSetup
                  ? 'Claim Admin & Open Panel'
                  : 'Sign In to Panel'}
            </button>
          </form>
        )}

        <div className="mt-6 pt-5 border-t border-stone-200 dark:border-white/[0.08] flex items-center justify-between text-xs text-stone-500 dark:text-[#8E8D8A]">
          <span>SQLite Persistence &amp; RBAC</span>
          <span>Bearer Session</span>
        </div>
      </div>
    </div>
  );
}
