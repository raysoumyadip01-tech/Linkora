import React from 'react';
import { Menu, LogIn, LogOut, User } from 'lucide-react';
import type { UserProfile } from '../../server/types/index.ts';

interface NavbarProps {
  user: UserProfile | null;
  onOpenMobileMenu: () => void;
  onOpenAuth: () => void;
  onOpenProfile: () => void;
  onLogout: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  user,
  onOpenMobileMenu,
  onOpenAuth,
  onOpenProfile,
  onLogout,
}) => {
  const displayName = user?.fullName || user?.email || '';

  return (
    <header className="sticky top-0 z-20 h-16 w-full bg-[#FFFCF6] dark:bg-[#261D17] border-b border-[#E6D8C6] dark:border-[#3D3027]">
      <div className="h-full max-w-6xl mx-auto px-4 sm:px-8 lg:px-10 flex items-center justify-between gap-4">
        {/* Left: Mobile menu toggle + short tagline */}
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={onOpenMobileMenu}
            className="lg:hidden p-2 -ml-2 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] hover:bg-[#F5EFE4] dark:hover:bg-[#1C1511] cursor-pointer"
            aria-label="Open navigation menu"
          >
            <Menu className="w-4 h-4" />
          </button>

          <span className="text-xs sm:text-sm font-medium tracking-wide text-[#6F5A4B] dark:text-[#B8A596] whitespace-nowrap truncate">
            Stop. Scan. Stay Safe.
          </span>
        </div>

        {/* Right: User Profile + Sign Out or Sign In */}
        <div className="flex items-center gap-2.5 shrink-0">
          {user ? (
            <>
              <button
                type="button"
                onClick={onOpenProfile}
                className="inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] transition-colors max-w-[180px] sm:max-w-[220px] cursor-pointer"
                title={user.email}
              >
                <User className="w-3.5 h-3.5 text-[#76543B] dark:text-[#C69A6D] shrink-0" />
                <span className="truncate">{displayName}</span>
              </button>

              <button
                type="button"
                onClick={onLogout}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#991B1B] dark:hover:text-[#FCA5A5] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                title="Sign Out"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Sign Out</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Sign In</span>
            </button>
          )}
        </div>
      </div>
    </header>
  );
};
