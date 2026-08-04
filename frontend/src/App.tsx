import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";

import { AppShell } from "./components/AppShell";
import { Skeleton } from "./components/ui";

const DashboardPage = lazy(() => import("./pages/DashboardPage").then((module) => ({ default: module.DashboardPage })));
const UploadPage = lazy(() => import("./pages/UploadPage").then((module) => ({ default: module.UploadPage })));
const AnalysisDetailPage = lazy(() => import("./pages/AnalysisDetailPage").then((module) => ({ default: module.AnalysisDetailPage })));
const HuntPage = lazy(() => import("./pages/HuntPage").then((module) => ({ default: module.HuntPage })));
const ComparePage = lazy(() => import("./pages/ComparePage").then((module) => ({ default: module.ComparePage })));
const LoginPage = lazy(() => import("./pages/LoginPage").then((module) => ({ default: module.LoginPage })));

function LoadingRoute() {
  return (
    <div className="space-y-4" aria-label="Loading page">
      <Skeleton className="h-14 w-80 max-w-full" />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[1, 2, 3, 4].map((item) => <Skeleton key={item} className="h-32" />)}
      </div>
      <Skeleton className="h-[420px]" />
    </div>
  );
}

export default function App() {
  return (
    <Suspense fallback={<LoadingRoute />}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route element={<AppShell />}>
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/upload" element={<UploadPage />} />
          <Route path="/analysis/:id" element={<AnalysisDetailPage />} />
          <Route path="/hunt" element={<HuntPage />} />
          <Route path="/compare" element={<ComparePage />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Route>
      </Routes>
    </Suspense>
  );
}
