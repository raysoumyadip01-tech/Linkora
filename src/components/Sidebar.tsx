import React from 'react';
import {
  Home,
  History,
  Settings,
  User,
  LogOut,
  LogIn,
  X,
  Wrench,
  AlertTriangle,
  BookOpen,
} from 'lucide-react';
import { Logo } from './Logo.tsx';
import type { UserProfile } from '../../server/types/index.ts';

export type NavSection =
  | 'home'
  | 'history'
  | 'tools'
  | 'incidents'
  | 'awareness'
  | 'settings'
  | 'profile'
  | 'scanner';

interface SidebarProps {
  activeSection: NavSection;
  user: UserProfile | null;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onNavigateHome: () => void;
  onNavigateHistory: () => void;
  onNavigateTools: () => void;
  onNavigateIncidents: () => void;
  onNavigateAwareness: () => void;
  onNavigateSettings: () => void;
  onNavigateProfile: () => void;
  onOpenAuth: () => void;
  onLogout: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeSection,
  user,
  mobileOpen,
  onCloseMobile,
  onNavigateHome,
  onNavigateHistory,
  onNavigateTools,
  onNavigateIncidents,
  onNavigateAwareness,
  onNavigateSettings,
  onNavigateProfile,
  onOpenAuth,
  onLogout,
}) => {
  const navItems: Array<{
    id: NavSection;
    label: string;
    icon: React.ReactNode;
    onClick: () => void;
  }> = [
    {
      id: 'home',
      label: 'Home',
      icon: <Home className="w-4 h-4 shrink-0" />,
      onClick: () => {
        onNavigateHome();
        onCloseMobile();
      },
    },
    {
      id: 'history',
      label: 'Scan History',
      icon: <History className="w-4 h-4 shrink-0" />,
      onClick: () => {
        onNavigateHistory();
        onCloseMobile();
      },
    },
    {
      id: 'tools',
      label: 'Cybersecurity Tools Lab',
      icon: <Wrench className="w-4 h-4 shrink-0" />,
      onClick: () => {
        onNavigateTools();
        onCloseMobile();
      },
    },
    {
      id: 'incidents',
      label: 'Incident Response',
      icon: <AlertTriangle className="w-4 h-4 shrink-0" />,
      onClick: () => {
        onNavigateIncidents();
        onCloseMobile();
      },
    },
    {
      id: 'awareness',
      label: 'Cyber Awareness',
      icon: <BookOpen className="w-4 h-4 shrink-0" />,
      onClick: () => {
        onNavigateAwareness();
        onCloseMobile();
      },
    },
    {
      id: 'settings',
      label: 'Settings',
      icon: <Settings className="w-4 h-4 shrink-0" />,
      onClick: () => {
        onNavigateSettings();
        onCloseMobile();
      },
    },
    {
      id: 'profile',
      label: 'Profile / Account',
      icon: <User className="w-4 h-4 shrink-0" />,
      onClick: () => {
        onNavigateProfile();
        onCloseMobile();
      },
    },
  ];

  const sidebarContent = (
    <div className="h-full flex flex-col bg-[#FFFCF6] dark:bg-[#261D17] border-r border-[#E6D8C6] dark:border-[#3D3027]">
      {/* Brand Lockup */}
      <div className="h-16 px-5 flex items-center justify-between border-b border-[#E6D8C6] dark:border-[#3D3027] shrink-0">
        <button
          type="button"
          onClick={() => {
            onNavigateHome();
            onCloseMobile();
          }}
          className="text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-[#76543B]"
        >
          <Logo size="sm" showTagline={false} />
        </button>

        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 rounded-[2px] text-[#6F5A4B] hover:text-[#38291F] dark:text-[#B8A596] dark:hover:text-[#F5EFE4] cursor-pointer"
          aria-label="Close menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Navigation Links */}
      <nav className="flex-1 px-3 py-5 space-y-1.5 overflow-y-auto" aria-label="Main navigation">
        {navItems.map((item) => {
          const isActive =
            activeSection === item.id ||
            (item.id === 'home' && activeSection === 'scanner');
          return (
            <button
              key={item.id}
              type="button"
              onClick={item.onClick}
              className={`w-full flex items-center gap-3 px-3 py-2.5 text-xs rounded-[2px] transition-colors whitespace-nowrap cursor-pointer ${
                isActive
                  ? 'bg-[#F5EFE4] dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] border border-[#E6D8C6] dark:border-[#3D3027] font-semibold'
                  : 'text-[#6F5A4B] dark:text-[#B8A596] border border-transparent hover:bg-[#F5EFE4]/60 dark:hover:bg-[#1C1511]/60 hover:text-[#38291F] dark:hover:text-[#F5EFE4] font-medium'
              }`}
            >
              <span className={isActive ? 'text-[#76543B] dark:text-[#C69A6D]' : ''}>
                {item.icon}
              </span>
              <span className="truncate">{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Bottom Auth Action */}
      <div className="p-3 border-t border-[#E6D8C6] dark:border-[#3D3027] shrink-0">
        {user ? (
          <button
            type="button"
            onClick={() => {
              onLogout();
              onCloseMobile();
            }}
            className="w-full flex items-center gap-3 px-3 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#991B1B] dark:hover:text-[#FCA5A5] transition-colors whitespace-nowrap cursor-pointer"
          >
            <LogOut className="w-4 h-4 shrink-0" />
            <span>Sign Out</span>
          </button>
        ) : (
          <button
            type="button"
            onClick={() => {
              onOpenAuth();
              onCloseMobile();
            }}
            className="w-full flex items-center gap-3 px-3 py-2.5 rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] text-xs font-semibold hover:bg-[#5D422E] transition-colors whitespace-nowrap cursor-pointer"
          >
            <LogIn className="w-4 h-4 shrink-0" />
            <span>Sign In</span>
          </button>
        )}
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block fixed inset-y-0 left-0 w-56 z-30">
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-[#38291F]/40"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative w-64 max-w-[80vw] h-full z-10">
            {sidebarContent}
          </aside>
        </div>
      )}
    </>
  );
};
