import React, { useState, useEffect } from 'react';
import {
  User,
  Sun,
  Moon,
  Lock,
  LogOut,
  Trash2,
  CheckCircle2,
  AlertCircle,
  Loader2,
  LogIn,
} from 'lucide-react';
import type { UserProfile } from '../../server/types/index.ts';

interface SettingsPageProps {
  user: UserProfile | null;
  darkMode: boolean;
  onChangeTheme: (theme: 'light' | 'dark') => void;
  onUserUpdated: (user: UserProfile) => void;
  onOpenAuth: () => void;
  onLogout: () => void;
  onAccountDeleted: () => void;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  user,
  darkMode,
  onChangeTheme,
  onUserUpdated,
  onOpenAuth,
  onLogout,
  onAccountDeleted,
}) => {
  const [fullName, setFullName] = useState(user?.fullName || '');
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileMessage, setProfileMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordSaving, setPasswordSaving] = useState(false);
  const [passwordMessage, setPasswordMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [deleteOpen, setDeleteOpen] = useState(false);
  const [deleteConfirmText, setDeleteConfirmText] = useState('');
  const [deletePassword, setDeletePassword] = useState('');
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  useEffect(() => {
    setFullName(user?.fullName || '');
  }, [user]);

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setProfileSaving(true);
    setProfileMessage(null);

    try {
      const resp = await fetch('/api/auth/profile', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fullName }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Could not update your profile right now.');
      }
      onUserUpdated(data.user);
      setProfileMessage({ type: 'ok', text: 'Profile updated.' });
    } catch (err: unknown) {
      setProfileMessage({
        type: 'err',
        text: err instanceof Error ? err.message : 'Could not update your profile right now.',
      });
    } finally {
      setProfileSaving(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasswordMessage(null);

    if (newPassword.length < 8) {
      setPasswordMessage({ type: 'err', text: 'New password must be at least 8 characters long.' });
      return;
    }

    if (newPassword !== confirmPassword) {
      setPasswordMessage({ type: 'err', text: 'New passwords do not match.' });
      return;
    }

    setPasswordSaving(true);
    try {
      const resp = await fetch('/api/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Could not change your password right now.');
      }
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setPasswordMessage({ type: 'ok', text: 'Password updated successfully.' });
    } catch (err: unknown) {
      setPasswordMessage({
        type: 'err',
        text: err instanceof Error ? err.message : 'Could not change your password right now.',
      });
    } finally {
      setPasswordSaving(false);
    }
  };

  const handleDeleteAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setDeleteError(null);

    if (deleteConfirmText !== 'DELETE') {
      setDeleteError('Please type DELETE to confirm.');
      return;
    }

    if (!deletePassword) {
      setDeleteError('Please enter your current password.');
      return;
    }

    setDeleting(true);
    try {
      const resp = await fetch('/api/auth/account', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          password: deletePassword,
          confirmation: deleteConfirmText,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Could not delete your account right now.');
      }
      onAccountDeleted();
    } catch (err: unknown) {
      setDeleteError(err instanceof Error ? err.message : 'Could not delete your account right now.');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl sm:text-3xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
          Settings & Account
        </h1>
        <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596]">
          Manage your profile, appearance preference, and account security.
        </p>
      </div>

      {/* 1. Profile & Account Information */}
      <section className="p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-5">
        <div className="flex items-center gap-2.5 border-b border-[#E6D8C6] dark:border-[#3D3027] pb-3">
          <User className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D]" />
          <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
            Profile & Account
          </h2>
        </div>

        {user ? (
          <form onSubmit={handleSaveProfile} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1.5">
                  Profile Name
                </label>
                <input
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Your name"
                  className="w-full px-3.5 py-2.5 text-sm rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1.5">
                  Email Address
                </label>
                <input
                  type="email"
                  value={user.email}
                  disabled
                  className="w-full px-3.5 py-2.5 text-sm rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4] dark:bg-[#1C1511] text-[#6F5A4B] dark:text-[#B8A596] cursor-not-allowed"
                />
              </div>
            </div>

            <div className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              Member since{' '}
              <span className="font-mono tabular-nums">
                {new Date(user.createdAt).toLocaleDateString()}
              </span>
            </div>

            {profileMessage && (
              <div
                className={`p-3 rounded-[2px] border text-xs flex items-center gap-2 ${
                  profileMessage.type === 'ok'
                    ? 'bg-[#ECFDF5] dark:bg-[#132F23] border-[#166534] text-[#166534] dark:text-[#86EFAC]'
                    : 'bg-[#FEF2F2] dark:bg-[#451A1A] border-[#DC2626] text-[#991B1B] dark:text-[#FCA5A5]'
                }`}
              >
                {profileMessage.type === 'ok' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertCircle className="w-4 h-4 shrink-0" />
                )}
                <span>{profileMessage.text}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={profileSaving}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] disabled:opacity-50 cursor-pointer"
            >
              {profileSaving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              <span>Save Profile</span>
            </button>
          </form>
        ) : (
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="text-sm font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Guest Session
              </div>
              <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                Sign in or create an account to save your scan history and sync preferences across sessions.
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] shrink-0 cursor-pointer"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Sign In</span>
            </button>
          </div>
        )}
      </section>

      {/* 2. Theme Preference */}
      <section className="p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-4">
        <div className="flex items-center gap-2.5 border-b border-[#E6D8C6] dark:border-[#3D3027] pb-3">
          {darkMode ? (
            <Moon className="w-4 h-4 text-[#C69A6D]" />
          ) : (
            <Sun className="w-4 h-4 text-[#76543B]" />
          )}
          <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
            Appearance
          </h2>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <button
            type="button"
            onClick={() => onChangeTheme('light')}
            className={`p-4 rounded-[2px] border text-left transition-colors flex items-center justify-between cursor-pointer ${
              !darkMode
                ? 'border-[#76543B] bg-[#F5EFE4] text-[#38291F]'
                : 'border-[#3D3027] bg-[#1C1511] text-[#B8A596] hover:border-[#76543B]'
            }`}
          >
            <div>
              <div className="text-sm font-semibold">Coffee & Cream</div>
              <div className="text-xs opacity-80">Warm light theme (default)</div>
            </div>
            <Sun className="w-4 h-4 text-[#76543B]" />
          </button>

          <button
            type="button"
            onClick={() => onChangeTheme('dark')}
            className={`p-4 rounded-[2px] border text-left transition-colors flex items-center justify-between cursor-pointer ${
              darkMode
                ? 'border-[#C69A6D] bg-[#1C1511] text-[#F5EFE4]'
                : 'border-[#E6D8C6] bg-[#F5EFE4]/40 text-[#6F5A4B] hover:border-[#76543B]'
            }`}
          >
            <div>
              <div className="text-sm font-semibold">Dark Espresso</div>
              <div className="text-xs opacity-80">Low-light dark theme</div>
            </div>
            <Moon className="w-4 h-4 text-[#C69A6D]" />
          </button>
        </div>
      </section>

      {/* 3. Change Password & Account Management (Signed-in Only) */}
      {user && (
        <>
          <section className="p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-5">
            <div className="flex items-center gap-2.5 border-b border-[#E6D8C6] dark:border-[#3D3027] pb-3">
              <Lock className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D]" />
              <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                Change Password
              </h2>
            </div>

            <form onSubmit={handleChangePassword} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1.5">
                  Current Password
                </label>
                <input
                  type="password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  required
                  className="w-full px-3.5 py-2.5 text-sm rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1.5">
                    New Password (min 8 characters)
                  </label>
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    required
                    className="w-full px-3.5 py-2.5 text-sm rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
                  />
                </div>

                <div>
                  <label className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1.5">
                    Confirm New Password
                  </label>
                  <input
                    type="password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    required
                    className="w-full px-3.5 py-2.5 text-sm rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
                  />
                </div>
              </div>

              {passwordMessage && (
                <div
                  className={`p-3 rounded-[2px] border text-xs flex items-center gap-2 ${
                    passwordMessage.type === 'ok'
                      ? 'bg-[#ECFDF5] dark:bg-[#132F23] border-[#166534] text-[#166534] dark:text-[#86EFAC]'
                      : 'bg-[#FEF2F2] dark:bg-[#451A1A] border-[#DC2626] text-[#991B1B] dark:text-[#FCA5A5]'
                  }`}
                >
                  {passwordMessage.type === 'ok' ? (
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                  ) : (
                    <AlertCircle className="w-4 h-4 shrink-0" />
                  )}
                  <span>{passwordMessage.text}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={passwordSaving}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] disabled:opacity-50 cursor-pointer"
              >
                {passwordSaving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                <span>Update Password</span>
              </button>
            </form>
          </section>

          {/* 4. Sign Out & Delete Account */}
          <section className="p-6 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="space-y-0.5">
                <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                  Session & Account Actions
                </h2>
                <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                  Sign out of this browser or permanently remove your account.
                </p>
              </div>

              <button
                type="button"
                onClick={onLogout}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] shrink-0 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign Out</span>
              </button>
            </div>

            <div className="pt-4 border-t border-[#E6D8C6] dark:border-[#3D3027] space-y-3">
              {!deleteOpen ? (
                <button
                  type="button"
                  onClick={() => setDeleteOpen(true)}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#991B1B] dark:text-[#FCA5A5] hover:underline underline-offset-4 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Delete my account and saved data</span>
                </button>
              ) : (
                <form
                  onSubmit={handleDeleteAccount}
                  className="p-4 rounded-[2px] border border-[#DC2626] dark:border-[#991B1B] bg-[#FEF2F2] dark:bg-[#451A1A] space-y-3"
                >
                  <div className="text-xs font-semibold text-[#991B1B] dark:text-[#FCA5A5]">
                    Permanent Account Deletion
                  </div>
                  <p className="text-xs text-[#991B1B] dark:text-[#FCA5A5]">
                    This permanently removes your account, login sessions, preferences, and all saved scan history.
                  </p>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-[#991B1B] dark:text-[#FCA5A5] mb-1">
                        Type DELETE to confirm
                      </label>
                      <input
                        type="text"
                        value={deleteConfirmText}
                        onChange={(e) => setDeleteConfirmText(e.target.value)}
                        placeholder="DELETE"
                        className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#DC2626] bg-[#FFFCF6] dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
                      />
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-[#991B1B] dark:text-[#FCA5A5] mb-1">
                        Current Password
                      </label>
                      <input
                        type="password"
                        value={deletePassword}
                        onChange={(e) => setDeletePassword(e.target.value)}
                        placeholder="Enter password"
                        className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#DC2626] bg-[#FFFCF6] dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]"
                      />
                    </div>
                  </div>

                  {deleteError && (
                    <div className="text-xs font-medium text-[#991B1B] dark:text-[#FCA5A5]">
                      {deleteError}
                    </div>
                  )}

                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        setDeleteOpen(false);
                        setDeleteError(null);
                      }}
                      className="px-3 py-1.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] bg-[#FFFCF6] text-[#38291F] cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={deleting}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-[2px] bg-[#991B1B] text-white hover:bg-[#7F1D1D] disabled:opacity-50 cursor-pointer"
                    >
                      {deleting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                      <span>Permanently Delete Account</span>
                    </button>
                  </div>
                </form>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
};
