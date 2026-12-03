import { DragEvent, FormEvent, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ApiError, api, formatBytes, uploadFile, type FileItem, type Job } from "../api";

const CATEGORIES = ["", "document", "spreadsheet", "image", "archive", "media", "other"];
const MASK = "••••••••";

export default function FilesPage() {
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const [category, setCategory] = useState("");
  const [sharedOnly, setSharedOnly] = useState(false);
  const [items, setItems] = useState<FileItem[]>([]);
  const [progress, setProgress] = useState<number | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [error, setError] = useState("");
  const [shareTarget, setShareTarget] = useState<FileItem | null>(null);
  const [shareName, setShareName] = useState("");
  const [extractTarget, setExtractTarget] = useState<FileItem | null>(null);
  const [manual, setManual] = useState(false);
  const [password, setPassword] = useState("");
  const [job, setJob] = useState<Job | null>(null);

  async function load(nextCategory = category, nextShared = sharedOnly) {
    const params = new URLSearchParams();
    if (nextCategory) params.set("type", nextCategory);
    if (nextShared) params.set("sharedWithMe", "true");
    const query = params.toString();
    const data = await api<{ items: FileItem[] }>(`/files${query ? `?${query}` : ""}`);
    setItems(data.items);
  }

  useEffect(() => {
    load().catch((err) => setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error")));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [category, sharedOnly, i18n.language]);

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

  function onDrop(event: DragEvent<HTMLElement>) {
    event.preventDefault();
    setDragOver(false);
    void onFiles(event.dataTransfer.files);
  }

  async function remove(item: FileItem) {
    if (!window.confirm(t("confirmDelete"))) return;
    try {
      await api(`/files/${item.id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  async function share(event: FormEvent) {
    event.preventDefault();
    if (!shareTarget) return;
    try {
      await api(`/files/${shareTarget.id}/shares`, {
        method: "POST",
        body: JSON.stringify({ username: shareName, permission: "read" }),
      });
      setShareTarget(null);
      setShareName("");
    } catch (err) {
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  async function extract(item: FileItem, body: Record<string, unknown>) {
    setError("");
    try {
      const next = await api<Job>(`/files/${item.id}/extract`, { method: "POST", body: JSON.stringify(body) });
      setPassword("");
      setJob(next);
      if (next.status === "failed" && next.errorCode === "password_incorrect") {
        setManual(true);
        setError(t("error.password_incorrect"));
      } else if (next.status === "failed" && next.errorCode) {
        setError(t(`error.${next.errorCode}`, next.errorCode));
      } else if (next.status === "succeeded") {
        setExtractTarget(null);
        await load();
      }
    } catch (err) {
      if (err instanceof ApiError && (err.message === "password_required" || err.message === "password_not_saved")) {
        setManual(true);
        setExtractTarget(item);
      }
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  async function deleteSaved(item: FileItem) {
    if (!window.confirm(t("confirmDeletePassword"))) return;
    setError("");
    try {
      await api(`/files/${item.id}/password`, { method: "DELETE" });
      const updated = { ...item, hasSavedPassword: false };
      setManual(true);
      setPassword("");
      setExtractTarget(updated);
      setItems((current) => current.map((row) => (row.id === item.id ? updated : row)));
    } catch (err) {
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  function openExtract(item: FileItem) {
    setError("");
    setJob(null);
    setPassword("");
    setManual(!(item.encryption === "required" && item.hasSavedPassword));
    if (item.encryption !== "required") {
      void extract(item, {});
      setExtractTarget(item);
      return;
    }
    setExtractTarget(item);
  }

  useEffect(() => {
    if (!job || job.status === "succeeded" || job.status === "failed") return;
    const timer = window.setInterval(() => {
      api<Job>(`/jobs/${job.id}`)
        .then(async (next) => {
          setJob(next);
          if (next.status === "succeeded") {
            setExtractTarget(null);
            await load();
          }
          if (next.status === "failed" && next.errorCode) {
            if (next.errorCode === "password_incorrect") setManual(true);
            setError(t(`error.${next.errorCode}`, next.errorCode));
          }
        })
        .catch(() => undefined);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [job, t]);

  const showSaved = Boolean(extractTarget && extractTarget.encryption === "required" && extractTarget.hasSavedPassword && !manual);

  return (
    <main className="page stack">
      <section
        className={dragOver ? "card drop over" : "card drop"}
        onDragOver={(event) => {
          event.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={onDrop}
      >
        <div className="row" style={{ justifyContent: "space-between" }}>
          <div>
            <strong>{t("upload")}</strong>
            <p className="muted">{t("dropHint")}</p>
          </div>
          <label className="primary">
            {t("upload")}
            <input
              type="file"
              multiple
              hidden
              onChange={(event) => {
                void onFiles(event.target.files);
                event.target.value = "";
              }}
            />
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
        <button className={sharedOnly ? "chip active" : "chip"} type="button" onClick={() => setSharedOnly((value) => !value)}>
          {t("sharedWithMe")}
        </button>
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
                <th>{t("actions")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id} className="clickable" onClick={() => navigate(`/library/${item.id}`)}>
                  <td>
                    {item.originalFilename}
                    <div className="muted">{item.sourceArchiveId ? t("fromArchive") : t(`source.${item.source}`)}</div>
                  </td>
                  <td>{t(`category.${item.category}`)}</td>
                  <td>{formatBytes(item.size)}</td>
                  <td>{new Date(item.createdAt).toLocaleString(i18n.language)}</td>
                  <td onClick={(event) => event.stopPropagation()}>
                    <div className="actions">
                      <a className="ghost" href={`/files/${item.id}/download`}>{t("download")}</a>
                      {item.access === "owner" && (
                        <button className="ghost" type="button" onClick={() => void remove(item)}>{t("delete")}</button>
                      )}
                      {item.access === "owner" && (
                        <button className="ghost" type="button" onClick={() => { setShareTarget(item); setShareName(""); }}>{t("share")}</button>
                      )}
                      <button className="ghost" type="button" disabled={!item.extractable} onClick={() => openExtract(item)}>{t("extract")}</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {shareTarget && (
        <div className="modal-back" onClick={() => setShareTarget(null)}>
          <form className="card modal stack" onClick={(event) => event.stopPropagation()} onSubmit={(event) => void share(event)}>
            <h2 style={{ margin: 0 }}>{t("share")}</h2>
            <p className="muted">{shareTarget.originalFilename}. {t("shareHint")}</p>
            <label>
              {t("username")}
              <input value={shareName} onChange={(event) => setShareName(event.target.value)} required />
            </label>
            <div className="row">
              <button className="primary" type="submit">{t("shareAction")}</button>
              <button className="ghost" type="button" onClick={() => setShareTarget(null)}>{t("back")}</button>
            </div>
          </form>
        </div>
      )}

      {extractTarget && (
        <div className="modal-back" onClick={() => setExtractTarget(null)}>
          <div className="card modal stack" onClick={(event) => event.stopPropagation()}>
            <h2 style={{ margin: 0 }}>{t("extract")}</h2>
            <p className="muted">{extractTarget.originalFilename}</p>
            {showSaved && (
              <>
                <p className="muted">{t("savedHint")}</p>
                <input readOnly value={MASK} type="password" aria-label={t("password")} />
                <div className="row">
                  <button className="primary" type="button" onClick={() => void extract(extractTarget, { useSavedPassword: true })}>{t("useSaved")}</button>
                  <button className="ghost" type="button" onClick={() => { setManual(true); setPassword(""); }}>{t("switchManual")}</button>
                  <button className="danger" type="button" onClick={() => void deleteSaved(extractTarget)}>{t("deletePassword")}</button>
                </div>
              </>
            )}
            {extractTarget.encryption === "required" && !showSaved && (
              <form className="stack" onSubmit={(event) => { event.preventDefault(); void extract(extractTarget, { password }); }}>
                <p className="muted">{t("manualHint")}</p>
                <label>
                  {t("enterPassword")}
                  <input value={password} onChange={(event) => setPassword(event.target.value)} type="password" autoComplete="off" required />
                </label>
                <button className="primary" type="submit">{t("startExtract")}</button>
              </form>
            )}
            {job && (
              <p>{t("jobProgress")}: {t(`job.${job.status}`, job.status)} · {t("filesDone")} {job.filesDone}{job.filesTotal !== null ? ` / ${job.filesTotal}` : ""}</p>
            )}
            <button className="ghost" type="button" onClick={() => setExtractTarget(null)}>{t("back")}</button>
          </div>
        </div>
      )}
    </main>
  );
}
