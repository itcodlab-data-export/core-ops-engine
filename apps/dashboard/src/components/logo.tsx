export function Logo() {
  return (
    <span className="flex items-center gap-2.5" data-testid="brand-logo">
      <svg width="28" height="22" viewBox="0 0 28 22" fill="none" strokeWidth="4.5" strokeLinecap="square" aria-hidden="true">
        <path d="M4 4l7 7-7 7" stroke="#38B6FF" />
        <path d="M15 4l7 7-7 7" stroke="#FF3131" />
      </svg>
      <span className="text-[17px] font-semibold tracking-tight">Core Ops</span>
    </span>
  );
}
