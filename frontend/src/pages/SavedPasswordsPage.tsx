import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ApiError, api } from "../api";

type SavedPassword = {
  fileId: string;
  originalFilename: string;
  updatedAt: string;
};

export default function SavedPasswordsPage() {
  const { t, i18n } = useTranslation();
  const [items, setItems] = useState<SavedPassword[]>([]);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  async function load() {
    const data = await api<{ items: SavedPassword[] }>("/me/passwords");
    setItems(data.items);
  }

  useEffect(() => {
    load().catch((err) => setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error")));
  }, [t]);

  async function remove(item: SavedPassword) {
    if (!window.confirm(t("confirmDeletePassword"))) return;
    setError("");
    setMessage("");
    try {
      await api(`/files/${item.fileId}/password`, { method: "DELETE" });
      setMessage(t("passwordDeleted"));
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  return (
    <main className="page stack">
      <section className="card stack">
        <h1 style={{ margin: 0 }}>{t("savedPasswords")}</h1>
        <p className="muted">{t("savedPasswordsHint")}</p>
        {message && <p className="ok">{message}</p>}
        {error && <p className="error">{error}</p>}
        {items.length === 0 ? <p className="muted">{t("savedPasswordsEmpty")}</p> : (
          <table>
            <thead>
              <tr>
                <th>{t("name")}</th>
                <th>{t("created")}</th>
                <th>{t("actions")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.fileId}>
                  <td><Link to={`/library/${item.fileId}`}>{item.originalFilename}</Link></td>
                  <td>{new Date(item.updatedAt).toLocaleString(i18n.language)}</td>
                  <td>
                    <button className="danger" type="button" onClick={() => void remove(item)}>{t("deletePassword")}</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}
