import React, { useState, useEffect } from 'react';
import { Shield, Globe, Lock, FileCheck2, Loader2 } from 'lucide-react';

interface ScanProgressIndicatorProps {
  scanType: 'url' | 'qr' | 'email' | 'domain';
  targetLabel?: string;
}

const PHASES = [
  {
    pct: 20,
    label: 'Inspecting address structure & formatting',
    detail: 'Checking for hidden lookalike characters, deceptive symbols, and suspicious link patterns.',
    icon: Globe,
  },
  {
    pct: 48,
    label: 'Checking network host & security certificates',
    detail: 'Validating public server records, redirect behavior, and connection security.',
    icon: Lock,
  },
  {
    pct: 76,
    label: 'Checking live phishing & malware intelligence',
    detail: 'Cross-referencing threat databases for reported phishing, fraud, and malware activity.',
    icon: Shield,
  },
  {
    pct: 92,
    label: 'Preparing your safety report',
    detail: 'Organizing confirmed threat warnings, structural observations, and recommended next steps.',
    icon: FileCheck2,
  },
];

const SAFETY_REMINDERS = [
  'A browser padlock icon only encrypts your connection; scammers can also obtain free HTTPS certificates.',
  'Urgent deadlines like "account suspended in 24 hours" are often used to pressure people into clicking quickly.',
  'Always check the main domain name right before the first slash before signing into any account.',
  'Preview QR code destinations carefully before opening them on your phone.',
];

export const ScanProgressIndicator: React.FC<ScanProgressIndicatorProps> = ({ scanType, targetLabel }) => {
  const [phaseIndex, setPhaseIndex] = useState(0);
  const [progressPct, setProgressPct] = useState(14);
  const [tipIndex, setTipIndex] = useState(0);

  useEffect(() => {
    const timer1 = setTimeout(() => {
      setPhaseIndex(1);
      setProgressPct(46);
    }, 950);

    const timer2 = setTimeout(() => {
      setPhaseIndex(2);
      setProgressPct(74);
    }, 2100);

    const timer3 = setTimeout(() => {
      setPhaseIndex(3);
      setProgressPct(92);
    }, 3600);

    const tipInterval = setInterval(() => {
      setTipIndex((prev) => (prev + 1) % SAFETY_REMINDERS.length);
    }, 3800);

    return () => {
      clearTimeout(timer1);
      clearTimeout(timer2);
      clearTimeout(timer3);
      clearInterval(tipInterval);
    };
  }, []);

  const currentPhase = PHASES[phaseIndex];
  const PhaseIcon = currentPhase.icon;

  return (
    <div className="w-full max-w-2xl mx-auto rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] p-6 sm:p-8 space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-center gap-3.5 min-w-0">
          <div className="w-10 h-10 rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] flex items-center justify-center text-[#FFFCF6] dark:text-[#1C1511] shrink-0">
            <PhaseIcon className="w-5 h-5" />
          </div>

          <div className="min-w-0">
            <h3 className="font-display font-bold text-base sm:text-lg text-[#38291F] dark:text-[#F5EFE4]">
              Security Check in Progress
            </h3>
            <p className="text-xs font-mono text-[#6F5A4B] dark:text-[#B8A596] truncate max-w-xs sm:max-w-md">
              {targetLabel || `${scanType.toUpperCase()} target`}
            </p>
          </div>
        </div>

        <span className="text-sm font-mono font-semibold text-[#76543B] dark:text-[#C69A6D] shrink-0">
          {progressPct}%
        </span>
      </div>

      {/* Smooth Square Progress Bar */}
      <div className="space-y-2">
        <div className="w-full h-2.5 bg-[#E6D8C6] dark:bg-[#3D3027] overflow-hidden">
          <div
            className="h-full bg-[#76543B] dark:bg-[#C69A6D] transition-all duration-700 ease-out"
            style={{ width: `${progressPct}%` }}
          />
        </div>

        <div className="flex items-center justify-between text-xs text-[#6F5A4B] dark:text-[#B8A596]">
          <span className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">{currentPhase.label}</span>
          <span className="font-mono shrink-0">Step {phaseIndex + 1} of 4</span>
        </div>
      </div>

      {/* Active Stage Detail */}
      <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4] dark:bg-[#1C1511] text-xs text-[#38291F] dark:text-[#F5EFE4] leading-relaxed flex items-center gap-3">
        <Loader2 className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D] animate-spin shrink-0" />
        <span>{currentPhase.detail}</span>
      </div>

      {/* Stage Checklist */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
        {PHASES.map((phase, idx) => {
          const isDone = idx < phaseIndex;
          const isActive = idx === phaseIndex;
          return (
            <div
              key={phase.label}
              className={`p-3 rounded-[2px] border flex items-center justify-between gap-2 ${
                isActive
                  ? 'border-[#76543B] dark:border-[#C69A6D] bg-[#F5EFE4]/70 dark:bg-[#1C1511]'
                  : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17]'
              }`}
            >
              <span className={`truncate ${isActive || isDone ? 'font-semibold text-[#38291F] dark:text-[#F5EFE4]' : 'text-[#6F5A4B] dark:text-[#B8A596]'}`}>
                0{idx + 1}. {phase.label.split(' & ')[0]}
              </span>
              <span className="font-mono text-[11px] shrink-0 text-[#6F5A4B] dark:text-[#B8A596]">
                {isDone ? 'Done' : isActive ? 'Running' : 'Queued'}
              </span>
            </div>
          );
        })}
      </div>

      {/* Safety Tip */}
      <div className="pt-3 border-t border-[#E6D8C6] dark:border-[#3D3027] text-xs text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
        <span className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">Safety Tip: </span>
        <span>{SAFETY_REMINDERS[tipIndex]}</span>
      </div>
    </div>
  );
};
