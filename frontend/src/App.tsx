import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { useStore } from "./lib/store";
import Layout from "./components/Layout";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import { Loading } from "./components/ui";

const Landing = lazy(() => import("./pages/Landing"));
const Live = lazy(() => import("./pages/Live"));
const Ueba = lazy(() => import("./pages/Ueba"));
const Alerts = lazy(() => import("./pages/Alerts"));
const ThreatMap = lazy(() => import("./pages/ThreatMap"));
const Reports = lazy(() => import("./pages/Reports"));
const Audit = lazy(() => import("./pages/Audit"));
const Settings = lazy(() => import("./pages/Settings"));

function Guard({ children }: { children: JSX.Element }) { return useStore((s) => s.auth) ? children : <Navigate to="/login" replace />; }

export default function App() {
  return (
    <Suspense fallback={<div className="p-10"><Loading /></div>}>
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/login" element={<Login />} />
        <Route path="/console" element={<Guard><Layout /></Guard>}>
          <Route index element={<Overview />} />
          <Route path="live" element={<Live />} />
          <Route path="ueba" element={<Ueba />} />
          <Route path="alerts" element={<Alerts />} />
          <Route path="map" element={<ThreatMap />} />
          <Route path="reports" element={<Reports />} />
          <Route path="audit" element={<Audit />} />
          <Route path="settings" element={<Settings />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}
