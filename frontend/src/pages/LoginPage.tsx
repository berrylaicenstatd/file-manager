import { FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ApiError, api, type AuthOptions } from "../api";
import { setLanguage } from "../i18n";

export default function LoginPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const [options, setOptions] = useState<AuthOptions | null>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api<AuthOptions>("/auth/options").then(setOptions).catch(() => setOptions({ localEnabled: true, oidcEnabled: false, oidcLabel: "SSO" }));
  }, []);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      await api("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) });
      setPassword("");
      navigate("/");
    } catch (err) {
      setPassword("");
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  return (
    <div className="login-wrap">
      <form className="card login-card stack" onSubmit={submit}>
        <div className="row" style={{ justifyContent: "space-between" }}>
          <div>
            <h1 style={{ margin: 0 }}>{t("appName")}</h1>
            <p className="muted">{t("tagline")}</p>
          </div>
          <div className="lang">
            <button className="ghost" type="button" onClick={() => setLanguage("zh-HK")} aria-pressed={i18n.language === "zh-HK"}>繁</button>
            <button className="ghost" type="button" onClick={() => setLanguage("en")} aria-pressed={i18n.language === "en"}>EN</button>
          </div>
        </div>
        <label>
          {t("username")}
          <input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" required />
        </label>
        <label>
          {t("password")}
          <input value={password} onChange={(event) => setPassword(event.target.value)} type="password" autoComplete="current-password" required />
        </label>
        {error && <p className="error">{error}</p>}
        <button className="primary" type="submit">{t("login")}</button>
        {options?.oidcEnabled && (
          <a className="ghost" href="/auth/oidc/start" style={{ textAlign: "center" }}>
            {options.oidcLabel || t("ssoLogin")}
          </a>
        )}
      </form>
    </div>
  );
}
