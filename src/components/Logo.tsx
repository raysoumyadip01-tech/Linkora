import React from 'react';

interface LogoProps {
  size?: 'sm' | 'md' | 'lg';
  showTagline?: boolean;
  className?: string;
}

export const Logo: React.FC<LogoProps> = ({ size = 'md', showTagline = false, className = '' }) => {
  const iconSizes = {
    sm: 26,
    md: 34,
    lg: 44,
  };

  const textSizes = {
    sm: 'text-base',
    md: 'text-xl',
    lg: 'text-2xl',
  };

  const s = iconSizes[size];

  return (
    <div className={`flex items-center gap-2.5 select-none whitespace-nowrap shrink-0 ${className}`}>
      <svg
        width={s}
        height={s}
        viewBox="0 0 44 44"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="shrink-0"
        aria-hidden="true"
      >
        <path
          d="M22 4.5L7.5 10.5V20.5C7.5 30.2 13.7 39 22 41.5C30.3 39 36.5 30.2 36.5 20.5V10.5L22 4.5Z"
          fill="#76543B"
          stroke="#C69A6D"
          strokeWidth="2.2"
          strokeLinejoin="miter"
        />
        <path
          d="M15.5 22L20 26.5L29 17.5"
          stroke="#FFFCF6"
          strokeWidth="3"
          strokeLinecap="square"
          strokeLinejoin="miter"
        />
      </svg>

      <div className="flex flex-col leading-tight">
        <span className={`font-display font-bold tracking-tight text-[#38291F] dark:text-[#F5EFE4] ${textSizes[size]}`}>
          Linkora
        </span>
        {showTagline && (
          <span className="text-[11px] font-medium text-[#6F5A4B] dark:text-[#B8A596]">
            Stop. Scan. Stay Safe.
          </span>
        )}
      </div>
    </div>
  );
};
