import React, { useState, useEffect } from 'react';
import {
  Globe,
  QrCode,
  Mail,
  Search,
  ArrowLeft,
  ChevronRight,
  ShieldCheck,
} from 'lucide-react';
import heroPhoto from './assets/images/hero_editorial_photo_1797520792586.jpg';
import { Sidebar, type NavSection } from './components/Sidebar.tsx';
import { Navbar } from './components/Navbar.tsx';
import { QuickUrlPanel } from './components/QuickUrlPanel.tsx';
import { UrlScanner } from './components/scanners/UrlScanner.tsx';
import { QrScanner } from './components/scanners/QrScanner.tsx';
import { EmailScanner } from './components/scanners/EmailScanner.tsx';
import { DomainInspector } from './components/scanners/DomainInspector.tsx';
import { ScanResultCard } from './components/ScanResultCard.tsx';
import { HistoryPage } from './components/HistoryPage.tsx';
import { CybersecurityToolsLabPage } from './components/CybersecurityToolsLabPage.tsx';
import { IncidentResponsePage } from './components/IncidentResponsePage.tsx';
import { CyberAwarenessPage } from './components/CyberAwarenessPage.tsx';
import { SettingsPage } from './components/SettingsPage.tsx';
import { AuthModal } from './components/AuthModal.tsx';
import type {
  ScanResultPayload,
  ScanType,
  UserPreferences,
  UserProfile,
  DatabaseStatus,
} from '../server/types/index.ts';

const SCANNER_CARDS: Array<{
  id: ScanType;
  title: string;
  subtitle: string;
  icon: React.ReactNode;
}> = [
  {
    id: 'url',
    title: 'URL Scanner',
    subtitle: 'Check suspicious links',
    icon: <Globe className="w-5 h-5" />,
  },
  {
    id: 'qr',
    title: 'QR Code Scanner',
    subtitle: 'Preview QR destinations',
    icon: <QrCode className="w-5 h-5" />,
  },
  {
    id: 'email',
    title: 'Email Phishing Checker',
    subtitle: 'Inspect email threats',
    icon: <Mail className="w-5 h-5" />,
  },
  {
    id: 'domain',
    title: 'Website & Domain Inspector',
    subtitle: 'Verify domain trust',
    icon: <Search className="w-5 h-5" />,
  },
];

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('home');
  const [returnSection, setReturnSection] = useState<'home' | 'history' | 'scanner'>('home');
  const [activeTool, setActiveTool] = useState<ScanType>('url');
  const [currentResult, setCurrentResult] = useState<ScanResultPayload | null>(null);
  const [heroImageError, setHeroImageError] = useState(false);

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);

  const [user, setUser] = useState<UserProfile | null>(null);
  const [dbStatus, setDbStatus] = useState<DatabaseStatus | null>(null);

  const [darkMode, setDarkMode] = useState(() => {
    return localStorage.getItem('phishguard_theme') === 'dark';
  });

  useEffect(() => {
    if (darkMode) {
      document.documentElement.classList.add('dark');
      localStorage.setItem('phishguard_theme', 'dark');
    } else {
      document.documentElement.classList.remove('dark');
      localStorage.setItem('phishguard_theme', 'light');
    }
  }, [darkMode]);

  useEffect(() => {
    checkSession();
    checkDbHealth();
  }, []);

  const checkSession = async () => {
    try {
      const resp = await fetch('/api/auth/me');
      if (resp.ok) {
        const data = (await resp.json()) as {
          user: UserProfile | null;
          preferences?: UserPreferences | null;
        };
        setUser(data.user || null);
        if (data.preferences?.theme) {
          setDarkMode(data.preferences.theme === 'dark');
        }
      }
    } catch {
      // Offline
    }
  };

  const checkDbHealth = async () => {
    try {
      const resp = await fetch('/api/health/db');
      if (resp.ok) {
        const data = await resp.json();
        setDbStatus(data);
      }
    } catch {
      // Ignore
    }
  };

  const handleThemeChange = async (theme: 'light' | 'dark') => {
    setDarkMode(theme === 'dark');
    if (user) {
      try {
        await fetch('/api/auth/preferences', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ theme }),
        });
      } catch {
        // Local theme already applied
      }
    }
  };

  const handleLogout = async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // Ignore network issues on logout
    } finally {
      setUser(null);
      setCurrentResult(null);
      setActiveSection('home');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const handleAccountDeleted = () => {
    setUser(null);
    setCurrentResult(null);
    setActiveSection('home');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleScanComplete = (result: ScanResultPayload) => {
    setReturnSection(activeSection === 'scanner' ? 'scanner' : 'home');
    setCurrentResult(result);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateHome = () => {
    setCurrentResult(null);
    setActiveSection('home');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateHistory = () => {
    setCurrentResult(null);
    setActiveSection('history');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateTools = () => {
    setCurrentResult(null);
    setActiveSection('tools');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateIncidents = () => {
    setCurrentResult(null);
    setActiveSection('incidents');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateAwareness = () => {
    setCurrentResult(null);
    setActiveSection('awareness');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateSettings = () => {
    setCurrentResult(null);
    setActiveSection('settings');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const navigateProfile = () => {
    setCurrentResult(null);
    if (!user) {
      setAuthModalOpen(true);
      return;
    }
    setActiveSection('profile');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const openScanner = (tool: ScanType) => {
    setActiveTool(tool);
    setCurrentResult(null);
    setActiveSection('scanner');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen bg-[#F5EFE4] dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]">
      <Sidebar
        activeSection={activeSection}
        user={user}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onNavigateHome={navigateHome}
        onNavigateHistory={navigateHistory}
        onNavigateTools={navigateTools}
        onNavigateIncidents={navigateIncidents}
        onNavigateAwareness={navigateAwareness}
        onNavigateSettings={navigateSettings}
        onNavigateProfile={navigateProfile}
        onOpenAuth={() => setAuthModalOpen(true)}
        onLogout={handleLogout}
      />

      <div className="lg:pl-56 min-h-screen flex flex-col">
        <Navbar
          user={user}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onOpenAuth={() => setAuthModalOpen(true)}
          onOpenProfile={navigateProfile}
          onLogout={handleLogout}
        />

        <main className="flex-1 w-full max-w-6xl mx-auto px-4 sm:px-8 lg:px-10 py-8 sm:py-10">
          {currentResult ? (
            <div className="space-y-5">
              <button
                type="button"
                onClick={() => {
                  setCurrentResult(null);
                  setActiveSection(returnSection);
                }}
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#76543B] dark:text-[#C69A6D] hover:underline underline-offset-4 cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>
                  {returnSection === 'history'
                    ? 'Back to Scan History'
                    : returnSection === 'scanner'
                    ? 'Back to Scanner'
                    : 'Back to Home'}
                </span>
              </button>

              <ScanResultCard
                result={currentResult}
                isSignedIn={!!user}
                onReset={() => setCurrentResult(null)}
              />
            </div>
          ) : activeSection === 'history' ? (
            <HistoryPage
              user={user}
              onOpenAuth={() => setAuthModalOpen(true)}
              onNavigateHome={navigateHome}
              onSelectScan={(scan) => {
                setReturnSection('history');
                setCurrentResult(scan);
                window.scrollTo({ top: 0, behavior: 'smooth' });
              }}
            />
          ) : activeSection === 'tools' ? (
            <CybersecurityToolsLabPage />
          ) : activeSection === 'incidents' ? (
            <IncidentResponsePage
              user={user}
              onOpenAuth={() => setAuthModalOpen(true)}
            />
          ) : activeSection === 'awareness' ? (
            <CyberAwarenessPage user={user} />
          ) : activeSection === 'settings' || activeSection === 'profile' ? (
            <SettingsPage
              user={user}
              darkMode={darkMode}
              onChangeTheme={handleThemeChange}
              onUserUpdated={(updatedUser) => setUser(updatedUser)}
              onOpenAuth={() => setAuthModalOpen(true)}
              onLogout={handleLogout}
              onAccountDeleted={handleAccountDeleted}
            />
          ) : activeSection === 'scanner' ? (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <button
                  type="button"
                  onClick={navigateHome}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#76543B] dark:text-[#C69A6D] hover:underline underline-offset-4 cursor-pointer"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Home</span>
                </button>

                <div className="flex flex-wrap items-center gap-1.5">
                  {SCANNER_CARDS.map((card) => (
                    <button
                      key={card.id}
                      type="button"
                      onClick={() => setActiveTool(card.id)}
                      className={`px-3 py-1.5 text-xs rounded-[2px] border transition-colors whitespace-nowrap cursor-pointer ${
                        activeTool === card.id
                          ? 'border-[#76543B] dark:border-[#C69A6D] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] font-semibold'
                          : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F]'
                      }`}
                    >
                      {card.title}
                    </button>
                  ))}
                </div>
              </div>

              <div className="p-6 sm:p-10 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] shadow-[0_2px_10px_rgba(56,41,31,0.04)]">
                {activeTool === 'url' && <UrlScanner onScanComplete={handleScanComplete} />}
                {activeTool === 'qr' && <QrScanner onScanComplete={handleScanComplete} />}
                {activeTool === 'email' && <EmailScanner onScanComplete={handleScanComplete} />}
                {activeTool === 'domain' && <DomainInspector onScanComplete={handleScanComplete} />}
              </div>
            </div>
          ) : (
            /* Home View: Two-Column Hero (Realistic Editorial Photo + Compact URL Panel) + 4 Equal Scanner Cards */
            <div className="space-y-7">
              <section
                aria-label="Primary phishing scan workspace"
                className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch"
              >
                {/* Left Column: Realistic Editorial Photograph */}
                <div className="lg:col-span-7 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4] dark:bg-[#261D17] shadow-[0_2px_10px_rgba(56,41,31,0.04)] overflow-hidden h-[260px] sm:h-[330px] lg:h-[360px] flex items-center justify-center">
                  {!heroImageError ? (
                    <img
                      src={heroPhoto}
                      alt="Person sitting at a wooden desk carefully checking a website link on a laptop"
                      referrerPolicy="no-referrer"
                      onError={() => setHeroImageError(true)}
                      className="w-full h-full object-cover"
                    />
                  ) : (
                    <div className="w-full h-full flex flex-col items-center justify-center gap-3 p-8 bg-[#F5EFE4]/60 dark:bg-[#1C1511]">
                      <ShieldCheck className="w-16 h-16 text-[#76543B] dark:text-[#C69A6D] stroke-[1.5]" />
                      <span className="text-sm font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
                        Linkora Protection
                      </span>
                    </div>
                  )}
                </div>

                {/* Right Column: Compact URL Scanning Panel */}
                <div className="lg:col-span-5">
                  <QuickUrlPanel onScanComplete={handleScanComplete} />
                </div>
              </section>

              {/* Four Equal Square-Cornered Scanner Cards */}
              <section aria-label="Security scanners">
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
                  {SCANNER_CARDS.map((card) => (
                    <button
                      key={card.id}
                      type="button"
                      onClick={() => openScanner(card.id)}
                      className="text-left p-5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] shadow-[0_1px_6px_rgba(56,41,31,0.03)] hover:border-[#76543B] dark:hover:border-[#C69A6D] transition-colors cursor-pointer group flex flex-col justify-between gap-5"
                    >
                      <div className="space-y-3.5">
                        <div className="w-10 h-10 rounded-[2px] bg-[#F5EFE4] dark:bg-[#1C1511] border border-[#E6D8C6] dark:border-[#3D3027] flex items-center justify-center text-[#76543B] dark:text-[#C69A6D]">
                          {card.icon}
                        </div>
                        <div className="space-y-1">
                          <h2 className="font-display font-bold text-base text-[#38291F] dark:text-[#F5EFE4] leading-snug">
                            {card.title}
                          </h2>
                          <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                            {card.subtitle}
                          </p>
                        </div>
                      </div>

                      <div className="text-xs font-semibold text-[#76543B] dark:text-[#C69A6D] flex items-center gap-1 group-hover:translate-x-0.5 transition-transform">
                        <span>Open</span>
                        <ChevronRight className="w-3.5 h-3.5" />
                      </div>
                    </button>
                  ))}
                </div>
              </section>
            </div>
          )}
        </main>
      </div>

      <AuthModal
        isOpen={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        onAuthSuccess={(u, prefs) => {
          setUser(u);
          if (prefs?.theme) {
            setDarkMode(prefs.theme === 'dark');
          }
          checkDbHealth();
        }}
        dbStatus={dbStatus}
      />
    </div>
  );
}
