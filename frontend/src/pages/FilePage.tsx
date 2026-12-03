import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ApiError, api, formatBytes, type FileItem, type Job, type Share } from "../api";

const MASK = "••••••••";

export default function FilePage() {
  const { id = "" } = useParams();
  const { t, i18n } = useTranslation();
  const navigate = useNavigate();
  const [file, setFile] = useState<FileItem | null>(null);
  const [shares, setShares] = useState<Share[]>([]);
  const [children, setChildren] = useState<FileItem[]>([]);
  const [manual, setManual] = useState(false);
  const [password, setPassword] = useState("");
  const [job, setJob] = useState<Job | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [shareName, setShareName] = useState("");

  async function load() {
    const next = await api<FileItem>(`/files/${id}`);
    setFile(next);
    if (next.access === "owner") {
      setShares(await api<Share[]>(`/files/${id}/shares`));
    } else {
      setShares([]);
    }
    const extracted = await api<{ items: FileItem[] }>(`/files?sourceArchiveId=${encodeURIComponent(id)}`);
    setChildren(extracted.items);
  }

  useEffect(() => {
    load().catch((err) => setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error")));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  useEffect(() => {
    if (!job || job.status === "succeeded" || job.status === "failed") return;
    const timer = window.setInterval(() => {
      api<Job>(`/jobs/${job.id}`).then(setJob).catch(() => undefined);
    }, 1000);
    return () => window.clearInterval(timer);
  }, [job]);

  useEffect(() => {
    if (job?.status === "succeeded") {
      load().catch(() => undefined);
    }
    if (job?.status === "failed" && job.errorCode === "password_incorrect") {
      setManual(true);
      setPassword("");
      setError(t("error.password_incorrect"));
    } else if (job?.status === "failed" && job.errorCode) {
      setError(t(`error.${job.errorCode}`, job.errorCode));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [job?.status, job?.errorCode]);

  async function extract(body: Record<string, unknown>) {
    setError("");
    setMessage("");
    try {
      const next = await api<Job>(`/files/${id}/extract`, { method: "POST", body: JSON.stringify(body) });
      setPassword("");
      setJob(next);
      if (next.status === "failed" && next.errorCode === "password_incorrect") {
        setManual(true);
        setError(t("error.password_incorrect"));
      } else if (next.status === "failed" && next.errorCode) {
        setError(t(`error.${next.errorCode}`, next.errorCode));
      }
    } catch (err) {
      if (err instanceof ApiError && (err.message === "password_required" || err.message === "password_not_saved")) {
        setManual(true);
      }
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  async function removeFile() {
    if (!window.confirm(t("confirmDelete"))) return;
    try {
      await api(`/files/${id}`, { method: "DELETE" });
      navigate("/");
    } catch (err) {
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  async function removePassword() {
    if (!window.confirm(t("confirmDeletePassword"))) return;
    try {
      await api(`/files/${id}/password`, { method: "DELETE" });
      setMessage(t("passwordDeleted"));
      setManual(true);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  async function share(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      await api(`/files/${id}/shares`, { method: "POST", body: JSON.stringify({ username: shareName, permission: "read" }) });
      setShareName("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? t(`error.${err.message}`, err.message) : t("error.internal_error"));
    }
  }

  if (!file) return <p className="page">{error || t("loading")}</p>;
  const needsPassword = file.encryption === "required";
  const showSaved = needsPassword && file.hasSavedPassword && !manual;

  return (
    <main className="page stack">
      <Link to="/">{t("back")}</Link>
      {message && <p className="ok">{message}</p>}
      {error && <p className="error">{error}</p>}
      <section className="card stack">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h1 style={{ margin: 0 }}>{file.originalFilename}</h1>
          <div className="row">
            <a className="primary" href={`/files/${file.id}/download`}>{t("download")}</a>
            {file.access === "owner" && <button className="danger" type="button" onClick={() => void removeFile()}>{t("delete")}</button>}
          </div>
        </div>
        <dl className="meta">
          <dt>{t("type")}</dt><dd>{t(`category.${file.category}`)} · {file.mimeType}</dd>
          <dt>{t("size")}</dt><dd>{formatBytes(file.size)}</dd>
          <dt>{t("created")}</dt><dd>{new Date(file.createdAt).toLocaleString(i18n.language)}</dd>
          <dt>{t("source")}</dt><dd>{t(`source.${file.source}`)}</dd>
          <dt>{t("encryption")}</dt><dd>{t(`encryption.${file.encryption}`, file.encryption)}</dd>
          <dt>{t("access.owner")}</dt><dd>{t(`access.${file.access}`)}</dd>
          <dt>{t("sha256")}</dt><dd className="mono">{file.sha256}</dd>
        </dl>
      </section>

      {file.extractable && (
        <section className="card stack">
          <h2 style={{ margin: 0 }}>{t("extract")}</h2>
          {!needsPassword && <p>{t("extractConfirm")}</p>}
          {showSaved && (
            <>
              <p className="muted">{t("savedHint")}</p>
              <label>
                {t("password")}
                <input readOnly value={MASK} type="password" aria-label={t("password")} />
              </label>
              <div className="row">
                <button className="primary" type="button" onClick={() => void extract({ useSavedPassword: true })}>{t("useSaved")}</button>
                <button className="ghost" type="button" onClick={() => { setManual(true); setPassword(""); }}>{t("switchManual")}</button>
                <button className="danger" type="button" onClick={() => void removePassword()}>{t("deletePassword")}</button>
              </div>
            </>
          )}
          {needsPassword && !showSaved && (
            <form className="stack" onSubmit={(event) => { event.preventDefault(); void extract({ password }); }}>
              <p className="muted">{t("manualHint")}</p>
              <label>
                {t("enterPassword")}
                <input value={password} onChange={(event) => setPassword(event.target.value)} type="password" autoComplete="off" required />
              </label>
              <button className="primary" type="submit">{t("startExtract")}</button>
            </form>
          )}
          {!needsPassword && <button className="primary" type="button" onClick={() => void extract({})}>{t("startExtract")}</button>}
          {file.hasSavedPassword && (
            <button className="danger" type="button" onClick={() => void removePassword()}>{t("deletePassword")}</button>
          )}
          {job && (
            <div>
              <h3>{t("jobProgress")}</h3>
              <p>{t(`job.${job.status}`, job.status)}</p>
              <p className="muted">{t("filesDone")}: {job.filesDone}{job.filesTotal !== null ? ` / ${job.filesTotal}` : ""}</p>
              <p className="muted">{t("bytesDone")}: {formatBytes(job.bytesDone)}</p>
            </div>
          )}
        </section>
      )}

      {children.length > 0 && (
        <section className="card">
          <h2>{t("extractedFiles")}</h2>
          <ul>
            {children.map((child) => (
              <li key={child.id}><Link to={`/library/${child.id}`}>{child.originalFilename}</Link> · {t(`category.${child.category}`)}</li>
            ))}
          </ul>
        </section>
      )}

      {file.access === "owner" && (
        <section className="card stack">
          <h2 style={{ margin: 0 }}>{t("share")}</h2>
          <p className="muted">{t("shareHint")}</p>
          <form className="row" onSubmit={(event) => void share(event)}>
            <label>
              {t("username")}
              <input value={shareName} onChange={(event) => setShareName(event.target.value)} required />
            </label>
            <button className="primary" type="submit">{t("shareAction")}</button>
          </form>
          {shares.length === 0 ? <p className="muted">{t("noShares")}</p> : (
            <ul>
              {shares.map((share) => (
                <li key={share.id} className="row">
                  <span>{share.granteeUsername} · {t("permission.read")}</span>
                  <button className="danger" type="button" onClick={() => void api(`/files/${id}/shares/${share.granteeUserId}`, { method: "DELETE" }).then(load)}>
                    {t("unshare")}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </main>
  );
}
