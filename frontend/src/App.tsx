import { useEffect, useState } from "react";
import { Link, Navigate, Outlet, Route, Routes, useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, type User } from "./api";
import { setLanguage } from "./i18n";
import AdminPage from "./pages/AdminPage";
import FilePage from "./pages/FilePage";
import FilesPage from "./pages/FilesPage";
import LoginPage from "./pages/LoginPage";
import SavedPasswordsPage from "./pages/SavedPasswordsPage";

function Shell() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    api<User>("/auth/me")
      .then(setUser)
      .catch(() => navigate("/login"))
      .finally(() => setReady(true));
  }, [navigate]);

  async function logout() {
    await api("/auth/logout", { method: "POST" });
    navigate("/login");
  }

  if (!ready || !user) return <p className="page">{t("loading")}</p>;

  return (
    <div className="shell">
      <header className="topbar">
        <Link to="/" className="brand">
          <strong>{t("appName")}</strong>
          <span>{t("tagline")}</span>
        </Link>
        <div className="top-actions">
          <div className="lang" aria-label={t("language")}>
            <button className="ghost" type="button" onClick={() => setLanguage("zh-HK")} aria-pressed={i18n.language === "zh-HK"}>
              繁
            </button>
            <button className="ghost" type="button" onClick={() => setLanguage("en")} aria-pressed={i18n.language === "en"}>
              EN
            </button>
          </div>
          <Link className="navlink" to="/passwords">{t("savedPasswords")}</Link>
          {user.role === "admin" && <Link className="navlink" to="/audit">{t("audit")}</Link>}
          <span className="who">{user.displayName}</span>
          <button className="ghost" type="button" onClick={logout}>{t("logout")}</button>
        </div>
      </header>
      <Outlet context={user} />
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<Shell />}>
        <Route path="/" element={<FilesPage />} />
        <Route path="/library/:id" element={<FilePage />} />
        <Route path="/passwords" element={<SavedPasswordsPage />} />
        <Route path="/audit" element={<AdminPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
