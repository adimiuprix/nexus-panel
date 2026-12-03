import { useState, type FormEvent } from 'react';
import { loginStatic } from '../data/staticControlPlane';
import type { UserAccount } from '../types/nexus';
import { FaIcon } from './FaIcon';

interface LoginViewProps {
  onAuthenticated: (user: UserAccount) => void;
}

export function LoginView({ onAuthenticated }: LoginViewProps) {
  const [email, setEmail] = useState('admin@nexuspanel.io');
  const [password, setPassword] = useState('nexus-admin-2026');
  const [twoFactorCode, setTwoFactorCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    const result = loginStatic(email, password, twoFactorCode);
    setSubmitting(false);
    if (result.error || !result.user) {
      setError(result.error || 'Authentication failed.');
    } else {
      onAuthenticated(result.user);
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
              Your Servers. One Control Center.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="login-email" className="block text-xs font-medium text-stone-700 dark:text-[#B8B6B2] mb-1.5">
              Administrator Email
            </label>
            <input
              id="login-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3.5 py-2.5 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40 focus:border-[#EA4C18]"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-stone-700 dark:text-[#B8B6B2] mb-1.5">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3.5 py-2.5 text-sm rounded-xl border border-stone-200 dark:border-white/[0.1] bg-stone-50 dark:bg-[#0E0E10] text-stone-900 dark:text-[#F3F1EE] focus:outline-none focus:ring-2 focus:ring-[#EA4C18]/40 focus:border-[#EA4C18]"
            />
          </div>

          <div>
            <label htmlFor="login-2fa" className="block text-xs font-medium text-stone-700 dark:text-[#B8B6B2] mb-1.5">
              Two-Factor Code (optional for demo)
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
            {submitting ? 'Authenticating...' : 'Sign In to Control Plane'}
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-stone-200 dark:border-white/[0.08] flex items-center justify-between text-xs text-stone-500 dark:text-[#8E8D8A]">
          <span>RBAC &amp; Audit Logging Active</span>
          <span>TLS 1.3 Session</span>
        </div>
      </div>
    </div>
  );
}
