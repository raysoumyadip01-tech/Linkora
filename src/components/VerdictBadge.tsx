import React from 'react';
import { ShieldCheck, AlertTriangle, ShieldX, HelpCircle } from 'lucide-react';
import type { VerdictType } from '../../server/types/index.ts';

interface VerdictBadgeProps {
  verdict: VerdictType;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export const VerdictBadge: React.FC<VerdictBadgeProps> = ({ verdict, size = 'md', className = '' }) => {
  const configs: Record<
    VerdictType,
    {
      bg: string;
      text: string;
      border: string;
      darkBg: string;
      darkText: string;
      darkBorder: string;
      icon: React.ComponentType<{ className?: string }>;
      label: string;
    }
  > = {
    MALICIOUS: {
      bg: 'bg-[#FEF2F2]',
      text: 'text-[#991B1B]',
      border: 'border-[#DC2626]',
      darkBg: 'dark:bg-[#451A1A]',
      darkText: 'dark:text-[#FCA5A5]',
      darkBorder: 'dark:border-[#991B1B]',
      icon: ShieldX,
      label: 'MALICIOUS',
    },
    SUSPICIOUS: {
      bg: 'bg-[#FFFBEB]',
      text: 'text-[#92400E]',
      border: 'border-[#D97706]',
      darkBg: 'dark:bg-[#3D2C0C]',
      darkText: 'dark:text-[#FCD34D]',
      darkBorder: 'dark:border-[#B45309]',
      icon: AlertTriangle,
      label: 'SUSPICIOUS',
    },
    'LIKELY SAFE': {
      bg: 'bg-[#F0FDF4]',
      text: 'text-[#166534]',
      border: 'border-[#16A34A]',
      darkBg: 'dark:bg-[#143820]',
      darkText: 'dark:text-[#86EFAC]',
      darkBorder: 'dark:border-[#15803D]',
      icon: ShieldCheck,
      label: 'LIKELY SAFE',
    },
    'UNABLE TO VERIFY': {
      bg: 'bg-[#F5EFE4]',
      text: 'text-[#38291F]',
      border: 'border-[#C69A6D]',
      darkBg: 'dark:bg-[#2F251E]',
      darkText: 'dark:text-[#F5EFE4]',
      darkBorder: 'dark:border-[#76543B]',
      icon: HelpCircle,
      label: 'UNABLE TO VERIFY',
    },
  };

  const config = configs[verdict] || configs['UNABLE TO VERIFY'];
  const Icon = config.icon;

  const sizeClasses = {
    sm: 'text-xs px-2.5 py-1 gap-1.5 font-semibold',
    md: 'text-xs sm:text-sm px-3.5 py-1.5 gap-2 font-bold',
    lg: 'text-sm sm:text-base px-4 py-2.5 gap-2 font-bold tracking-wide',
  };

  const iconSizes = {
    sm: 'w-3.5 h-3.5',
    md: 'w-4 h-4',
    lg: 'w-5 h-5',
  };

  return (
    <span
      className={`inline-flex items-center rounded-[2px] border whitespace-nowrap shrink-0 ${config.bg} ${config.text} ${config.border} ${config.darkBg} ${config.darkText} ${config.darkBorder} ${sizeClasses[size]} ${className}`}
    >
      <Icon className={`${iconSizes[size]} shrink-0`} />
      <span>{config.label}</span>
    </span>
  );
};
