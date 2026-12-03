import { FormEvent, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, api, type AuditEvent, type User } from "../api";

export default function AdminPage() {
  const { t, i18n } = useTranslation();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState("user");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  async function load() {
    const data = await api<{ items: AuditEvent[] }>("/admin/audit?limit=100");
    setEvents(data.items);
  }

  useEffect(() => {
    load().catch((err) => setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error")));
  }, [t]);

  async function createUser(event: FormEvent) {
    event.preventDefault();
    setError("");
    setMessage("");
    try {
      await api<User>("/admin/users", {
        method: "POST",
        body: JSON.stringify({ username, password, displayName, role }),
      });
      setPassword("");
      setUsername("");
      setDisplayName("");
      setMessage(t("userCreated"));
      await load();
    } catch (err) {
      setPassword("");
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  return (
    <main className="page stack">
      <section className="card stack">
        <h1 style={{ margin: 0 }}>{t("adminUsers")}</h1>
        <form className="row" onSubmit={(event) => void createUser(event)}>
          <label>{t("username")}<input value={username} onChange={(event) => setUsername(event.target.value)} required /></label>
          <label>{t("displayName")}<input value={displayName} onChange={(event) => setDisplayName(event.target.value)} /></label>
          <label>{t("password")}<input value={password} onChange={(event) => setPassword(event.target.value)} type="password" autoComplete="new-password" required /></label>
          <label>
            {t("role")}
            <select value={role} onChange={(event) => setRole(event.target.value)}>
              <option value="user">{t("role.user")}</option>
              <option value="admin">{t("role.admin")}</option>
            </select>
          </label>
          <button className="primary" type="submit">{t("createUser")}</button>
        </form>
        {message && <p className="ok">{message}</p>}
        {error && <p className="error">{error}</p>}
      </section>
      <section className="card">
        <h2>{t("audit")}</h2>
        {events.length === 0 ? <p className="muted">{t("noAudit")}</p> : (
          <table>
            <thead>
              <tr>
                <th>{t("when")}</th>
                <th>{t("actor")}</th>
                <th>{t("action")}</th>
                <th>{t("target")}</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.id}>
                  <td>{new Date(event.createdAt).toLocaleString(i18n.language)}</td>
                  <td>{event.actorUsername || "—"}</td>
                  <td>{event.action}</td>
                  <td className="mono">{event.targetType} {event.targetId || ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}
