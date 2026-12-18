import React, { useState } from 'react';
import { X, Lock, Mail, User, AlertCircle, Loader2, Info } from 'lucide-react';
import type { UserPreferences, UserProfile, DatabaseStatus } from '../../server/types/index.ts';

interface AuthModalProps {
  isOpen: boolean;
  onClose: () => void;
  onAuthSuccess: (user: UserProfile, preferences?: UserPreferences | null) => void;
  dbStatus: DatabaseStatus | null;
}

export const AuthModal: React.FC<AuthModalProps> = ({ isOpen, onClose, onAuthSuccess, dbStatus }) => {
  const [tab, setTab] = useState<'signin' | 'register'>('signin');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fullName, setFullName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!email || !password) {
      setError('Please fill in all required fields.');
      return;
    }

    if (tab === 'register' && password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }

    setLoading(true);

    try {
      const endpoint = tab === 'signin' ? '/api/auth/login' : '/api/auth/register';
      const body = tab === 'signin' ? { email, password } : { email, password, fullName };

      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

      const data = await resp.json();

      if (!resp.ok) {
        throw new Error(data.error || 'Could not complete sign-in right now.');
      }

      onAuthSuccess(data.user, data.preferences ?? null);
      onClose();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Sign-in could not be completed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50">
      <div className="w-full max-w-md rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] overflow-hidden">
        <div className="p-6 border-b border-[#E6D8C6] dark:border-[#3D3027] flex items-center justify-between">
          <div className="space-y-1">
            <h2 className="text-xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
              {tab === 'signin' ? 'Sign In to Linkora' : 'Create an Account'}
            </h2>
            <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              {tab === 'signin'
                ? 'Access your saved security reports.'
                : 'Save your future safety checks in your account.'}
            </p>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-[2px] text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F] dark:hover:text-[#F5EFE4] cursor-pointer"
            aria-label="Close sign in dialog"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {dbStatus && !dbStatus.connected && (
          <div className="m-6 mb-0 p-3.5 rounded-[2px] border border-[#C69A6D] dark:border-[#76543B] bg-[#F5EFE4] dark:bg-[#1C1511] text-xs text-[#38291F] dark:text-[#F5EFE4] flex items-start gap-2.5">
            <Info className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D] shrink-0 mt-0.5" />
            <p>
              Account storage is currently unavailable. You can continue using every security scanner immediately in Guest mode.
            </p>
          </div>
        )}

        <div className="p-6 pb-0">
          <div className="flex rounded-[2px] p-1 bg-[#F5EFE4] dark:bg-[#1C1511] border border-[#E6D8C6] dark:border-[#3D3027]">
            <button
              type="button"
              onClick={() => {
                setTab('signin');
                setError(null);
              }}
              className={`flex-1 py-2 text-xs font-semibold rounded-[2px] transition-colors cursor-pointer ${
                tab === 'signin'
                  ? 'bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] border border-[#E6D8C6] dark:border-[#3D3027]'
                  : 'text-[#6F5A4B] dark:text-[#B8A596]'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setTab('register');
                setError(null);
              }}
              className={`flex-1 py-2 text-xs font-semibold rounded-[2px] transition-colors cursor-pointer ${
                tab === 'register'
                  ? 'bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] border border-[#E6D8C6] dark:border-[#3D3027]'
                  : 'text-[#6F5A4B] dark:text-[#B8A596]'
              }`}
            >
              Register
            </button>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {tab === 'register' && (
            <div>
              <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1.5">
                Full Name
              </label>
              <div className="relative flex items-center">
                <User className="w-4 h-4 absolute left-3.5 text-[#6F5A4B] pointer-events-none" />
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Jane Doe"
                  className="w-full pl-10 pr-3.5 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] text-sm text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
                />
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1.5">
              Email Address
            </label>
            <div className="relative flex items-center">
              <Mail className="w-4 h-4 absolute left-3.5 text-[#6F5A4B] pointer-events-none" />
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.com"
                required
                className="w-full pl-10 pr-3.5 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] text-sm text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1.5">
              Password {tab === 'register' && '(min 8 characters)'}
            </label>
            <div className="relative flex items-center">
              <Lock className="w-4 h-4 absolute left-3.5 text-[#6F5A4B] pointer-events-none" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                required
                className="w-full pl-10 pr-3.5 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] text-sm text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
              />
            </div>
          </div>

          {error && (
            <div className="p-3 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-3 rounded-[2px] font-semibold text-xs bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] disabled:opacity-50 transition-colors flex items-center justify-center gap-2 cursor-pointer"
          >
            {loading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                <span>Please wait...</span>
              </>
            ) : (
              <span>{tab === 'signin' ? 'Sign In' : 'Create Account'}</span>
            )}
          </button>
        </form>

        <div className="px-6 py-4 bg-[#F5EFE4]/60 dark:bg-[#1C1511]/60 border-t border-[#E6D8C6] dark:border-[#3D3027] text-center">
          <button
            type="button"
            onClick={onClose}
            className="text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F] dark:hover:text-[#F5EFE4] cursor-pointer"
          >
            Continue scanning as Guest
          </button>
        </div>
      </div>
    </div>
  );
};
