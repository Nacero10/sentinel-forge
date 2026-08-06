import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  Bell,
  ChevronsUpDown,
  GitCompareArrows,
  LayoutDashboard,
  Menu,
  Search,
  ShieldCheck,
  UploadCloud,
  X,
} from "lucide-react";

import { useUiStore } from "../store/ui";
import { api } from "../lib/api";
import { Button, cn } from "./ui";

const navigation = [
  { to: "/dashboard", label: "Operations", icon: LayoutDashboard },
  { to: "/upload", label: "Batch analysis", icon: UploadCloud },
  { to: "/hunt", label: "Hunt & search", icon: Search },
  { to: "/compare", label: "Compare", icon: GitCompareArrows },
];

function Sidebar() {
  const { sidebarOpen, setSidebarOpen, viewerRole } = useUiStore();
  const { data: runtime } = useQuery({ queryKey: ["tool-status"], queryFn: api.toolStatus, refetchInterval: 30_000 });
  const availableTools = runtime ? Object.values(runtime.tools).filter((tool) => tool.available).length : 0;
  const realMode = runtime?.analysis_mode === "real";
  const [isDesktop, setIsDesktop] = useState(() => window.matchMedia("(min-width: 1024px)").matches);
  useEffect(() => {
    const query = window.matchMedia("(min-width: 1024px)");
    const update = () => setIsDesktop(query.matches);
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);
  const visibleNavigation = viewerRole === "manager"
    ? navigation.filter((item) => item.to === "/dashboard" || item.to === "/compare")
    : navigation;
  return (
    <>
      {sidebarOpen && (
        <button
          className="fixed inset-0 z-30 bg-slate-950/80 backdrop-blur-sm lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-label="Close navigation"
        />
      )}
      <aside
        inert={!isDesktop && !sidebarOpen ? true : undefined}
        aria-hidden={!isDesktop && !sidebarOpen}
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-800/90 bg-[#050c18]/96 backdrop-blur-xl transition-transform duration-200 lg:translate-x-0",
          sidebarOpen ? "translate-x-0" : "-translate-x-full",
        )}
      >
        <div className="flex h-16 items-center gap-3 border-b border-slate-800/80 px-5">
          <div className="grid size-9 place-items-center rounded-lg border border-violet-400/25 bg-violet-500/10 shadow-[0_0_22px_rgb(139_92_246/0.16)]">
            <ShieldCheck className="size-5 text-violet-300" aria-hidden="true" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-[0.16em] text-slate-100">SENTINEL</div>
            <div className="mono text-[9px] tracking-[0.28em] text-violet-400">FORGE // SOC</div>
          </div>
          <Button variant="ghost" className="ml-auto size-10 p-0 lg:hidden" onClick={() => setSidebarOpen(false)} aria-label="Close navigation">
            <X className="size-4" />
          </Button>
        </div>

        <nav className="flex-1 px-3 py-5" aria-label="Primary">
          <p className="mono px-3 pb-2 text-[9px] font-bold uppercase tracking-[0.24em] text-slate-600">Threat operations</p>
          <div className="space-y-1">
            {visibleNavigation.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  cn(
                    "group flex min-h-11 items-center gap-3 rounded-lg border px-3 text-sm font-medium transition",
                    isActive
                      ? "border-violet-400/20 bg-violet-500/10 text-violet-200 shadow-[inset_3px_0_0_#8b5cf6]"
                      : "border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100",
                  )
                }
              >
                <Icon className="size-[18px]" aria-hidden="true" />
                {label}
              </NavLink>
            ))}
          </div>
        </nav>

        <div className="m-3 rounded-xl border border-emerald-500/15 bg-emerald-500/[0.045] p-3.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
            <span className="relative flex size-2">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-emerald-400 opacity-40" />
              <span className="relative inline-flex size-2 rounded-full bg-emerald-400" />
            </span>
            {realMode ? "Static tools connected" : "Demonstration mode"}
          </div>
          <p className="mt-2 text-[11px] leading-5 text-slate-500">
            {realMode ? `${availableTools}/${Object.keys(runtime?.tools ?? {}).length} CLI tools available` : "Safe six-stage analysis simulator"}
          </p>
        </div>
      </aside>
    </>
  );
}

function Topbar() {
  const { viewerRole, setViewerRole, setSidebarOpen } = useUiStore();
  return (
    <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-slate-800/80 bg-slate-950/80 px-4 backdrop-blur-xl sm:px-6 lg:px-8">
      <Button variant="ghost" className="size-10 p-0 lg:hidden" onClick={() => setSidebarOpen(true)} aria-label="Open navigation">
        <Menu className="size-5" />
      </Button>
      <div className="hidden items-center gap-2 text-xs text-slate-500 sm:flex">
        <Activity className="size-4 text-emerald-400" aria-hidden="true" />
        <span className="mono">OPS-NODE-01</span>
        <span className="text-slate-700">/</span>
        <span>Protected enclave</span>
      </div>
      <div className="ml-auto flex items-center gap-2">
        <button
          className="hidden min-h-10 cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-3 text-xs text-slate-400 transition hover:border-slate-600 hover:text-white sm:flex"
          onClick={() => window.dispatchEvent(new KeyboardEvent("keydown", { key: "f", ctrlKey: true }))}
          aria-label="Open global search"
        >
          <Search className="size-3.5" />
          Search intelligence
          <kbd className="mono ml-4 rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 text-[9px]">Ctrl F</kbd>
        </button>
        <Button variant="ghost" className="relative size-10 p-0" aria-label="Notifications">
          <Bell className="size-[18px]" />
          <span className="absolute right-2 top-2 size-1.5 rounded-full bg-rose-400" />
        </Button>
        <button
          className="flex min-h-10 cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-2.5 text-left transition hover:border-slate-600"
          onClick={() => setViewerRole(viewerRole === "analyst" ? "manager" : "analyst")}
          aria-label={`Switch role. Current role: ${viewerRole}`}
        >
          <span className="grid size-7 place-items-center rounded-md bg-gradient-to-br from-violet-500 to-indigo-700 text-[10px] font-bold text-white">ME</span>
          <span className="hidden sm:block">
            <span className="block text-xs font-semibold text-slate-200">Demo Operator</span>
            <span className="block text-[9px] uppercase tracking-wider text-slate-500">{viewerRole}</span>
          </span>
          <ChevronsUpDown className="size-3 text-slate-600" />
        </button>
      </div>
    </header>
  );
}

export function AppShell() {
  const navigate = useNavigate();
  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const editing = target?.matches("input, textarea, select, [contenteditable='true']");
      if (event.ctrlKey && event.key.toLowerCase() === "u") {
        if (editing) return;
        event.preventDefault();
        navigate("/upload");
      }
      if (event.ctrlKey && event.key.toLowerCase() === "f") {
        if (editing) return;
        event.preventDefault();
        navigate("/hunt");
        window.setTimeout(() => document.querySelector<HTMLInputElement>("[data-global-search]")?.focus(), 50);
      }
      if (event.key === "Escape") {
        useUiStore.getState().setSidebarOpen(false);
        useUiStore.getState().setCommandOpen(false);
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [navigate]);

  return (
    <div className="min-h-screen">
      <div className="pointer-events-none fixed inset-0 grid-fade opacity-50" aria-hidden="true" />
      <Sidebar />
      <div className="relative lg:pl-64">
        <Topbar />
        <main id="main-content" className="mx-auto w-full max-w-[1680px] px-4 py-6 sm:px-6 lg:px-8 lg:py-7">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
