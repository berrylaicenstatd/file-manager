import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ApiError, api, formatBytes, uploadFile, type FileItem } from "../api";

const CATEGORIES = ["", "document", "spreadsheet", "image", "archive", "media", "other"];

export default function FilesPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const [category, setCategory] = useState("");
  const [items, setItems] = useState<FileItem[]>([]);
  const [progress, setProgress] = useState<number | null>(null);
  const [error, setError] = useState("");

  async function load(next = category) {
    const query = next ? `?type=${encodeURIComponent(next)}` : "";
    const data = await api<{ items: FileItem[] }>(`/files${query}`);
    setItems(data.items);
  }

  useEffect(() => {
    load().catch((err) => setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error")));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [category, i18n.language]);

  async function onFiles(list: FileList | null) {
    if (!list?.length) return;
    setError("");
    for (const file of Array.from(list)) {
      setProgress(0);
      try {
        await uploadFile(file, setProgress);
      } catch (err) {
        setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
        break;
      }
    }
    setProgress(null);
    await load();
  }

  return (
    <main className="page stack">
      <section className="card drop">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <div>
            <strong>{t("upload")}</strong>
            <p className="muted">{t("tagline")}</p>
          </div>
          <label className="primary">
            {t("upload")}
            <input type="file" multiple hidden onChange={(event) => { void onFiles(event.target.files); event.target.value = ""; }} />
          </label>
        </div>
        {progress !== null && (
          <div>
            <div className="progress" aria-valuenow={progress}><span style={{ width: `${progress}%` }} /></div>
            <p className="muted">{t("uploading")} {progress}%</p>
          </div>
        )}
        {error && <p className="error">{error}</p>}
      </section>
      <div className="filters">
        {CATEGORIES.map((code) => (
          <button key={code || "all"} className={category === code ? "chip active" : "chip"} type="button" onClick={() => setCategory(code)}>
            {code ? t(`category.${code}`) : t("all")}
          </button>
        ))}
      </div>
      <section className="card">
        {items.length === 0 ? <p className="muted">{t("empty")}</p> : (
          <table>
            <thead>
              <tr>
                <th>{t("name")}</th>
                <th>{t("type")}</th>
                <th>{t("size")}</th>
                <th>{t("created")}</th>
                <th>{t("source")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id} className="clickable" onClick={() => navigate(`/files/${item.id}`)}>
                  <td>{item.originalFilename}</td>
                  <td>{t(`category.${item.category}`)}</td>
                  <td>{formatBytes(item.size)}</td>
                  <td>{new Date(item.createdAt).toLocaleString(i18n.language)}</td>
                  <td>{item.sourceArchiveId ? t("fromArchive") : t(`source.${item.source}`)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}
