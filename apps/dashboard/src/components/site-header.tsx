"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { Logo } from "./logo";

export const ROUTES = [
  { href: "/", label: "Overview", testId: "nav-overview" },
  { href: "/gates", label: "Gates", testId: "nav-gates" },
  { href: "/reconciliation", label: "Reconciliation", testId: "nav-reconciliation" },
  { href: "/approvals", label: "Approvals", testId: "nav-approvals" },
  { href: "/channels", label: "Channels", testId: "nav-channels" },
  { href: "/ops", label: "Operations", testId: "nav-ops" },
] as const;

export function SiteHeader() {
  const path = usePathname();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [path]);

  return (
    <header className="sticky top-0 z-20 border-b border-line bg-white/80 backdrop-blur-xl" data-testid="site-header">
      <div className="mx-auto flex max-w-[1200px] flex-wrap items-center justify-between px-5 md:h-14 md:flex-nowrap md:px-8">
        <Link href="/" className="flex h-14 items-center rounded-md">
          <Logo />
        </Link>
        <button
          type="button"
          className="h-11 rounded-full px-4 font-medium text-action md:hidden"
          aria-expanded={open}
          aria-controls="main-nav"
          onClick={() => setOpen((v) => !v)}
          data-testid="nav-toggle"
        >
          {open ? "Close" : "Menu"}
        </button>
        <nav id="main-nav" aria-label="Main" className={`${open ? "block" : "hidden"} w-full pb-3 md:block md:w-auto md:pb-0`}>
          <ul className="flex flex-col md:flex-row md:gap-1">
            {ROUTES.map((r) => {
              const current = path === r.href;
              return (
                <li key={r.href}>
                  <Link
                    href={r.href}
                    aria-current={current ? "page" : undefined}
                    data-testid={r.testId}
                    className={`flex h-11 items-center rounded-full text-[15px] md:h-9 md:px-3 md:text-[14px] ${
                      current ? "font-semibold text-ink md:bg-canvas" : "text-muted hover:text-ink"
                    }`}
                  >
                    {r.label}
                  </Link>
                </li>
              );
            })}
          </ul>
        </nav>
      </div>
    </header>
  );
}
