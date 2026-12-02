export type User = {
  id: string;
  username: string;
  displayName: string;
  role: string;
};

export type FileItem = {
  id: string;
  ownerId: string;
  originalFilename: string;
  mimeType: string;
  category: string;
  size: number;
  sha256: string;
  createdAt: string;
  source: string;
  sourceArchiveId: string | null;
  archiveFormat: string | null;
  extractable: boolean;
  encryption: string;
  hasSavedPassword: boolean;
  access: string;
};

export type Job = {
  id: string;
  fileId: string | null;
  status: string;
  errorCode: string | null;
  filesTotal: number | null;
  filesDone: number;
  bytesDone: number;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
};

export type Share = {
  id: string;
  fileId: string;
  granteeUserId: string;
  granteeUsername: string;
  permission: string;
  createdAt: string;
};

export type AuditEvent = {
  id: string;
  actorId: string | null;
  actorUsername: string | null;
  action: string;
  targetType: string;
  targetId: string | null;
  detail: Record<string, unknown>;
  createdAt: string;
};

export type AuthOptions = {
  localEnabled: boolean;
  oidcEnabled: boolean;
  oidcLabel: string;
};

export class ApiError extends Error {
  status: number;
  extra: Record<string, unknown>;

  constructor(code: string, status = 400, extra: Record<string, unknown> = {}) {
    super(code);
    this.name = "ApiError";
    this.status = status;
    this.extra = extra;
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(path, { ...init, headers, credentials: "include" });
  const text = await response.text();
  const data = text ? (JSON.parse(text) as { detail?: { code?: string } }) : {};
  if (!response.ok) {
    const detail = data.detail;
    const code = detail && typeof detail === "object" && detail.code ? detail.code : "internal_error";
    if (response.status === 401 && path !== "/auth/login") {
      window.location.assign("/login");
    }
    throw new ApiError(code, response.status, detail && typeof detail === "object" ? detail : {});
  }
  return data as T;
}

export function uploadFile(file: File, onProgress: (percent: number) => void): Promise<FileItem> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/files");
    xhr.withCredentials = true;
    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable) {
        onProgress(Math.round((event.loaded / event.total) * 100));
      }
    };
    xhr.onload = () => {
      let data: { detail?: { code?: string } } = {};
      try {
        data = JSON.parse(xhr.responseText || "{}");
      } catch {
        reject(new ApiError("internal_error", xhr.status));
        return;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(data as FileItem);
        return;
      }
      reject(new ApiError(data.detail?.code || "internal_error", xhr.status, data.detail || {}));
    };
    xhr.onerror = () => reject(new ApiError("internal_error"));
    const body = new FormData();
    body.append("file", file);
    xhr.send(body);
  });
}

export function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = size / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(value >= 10 ? 0 : 1)} ${units[unit]}`;
}
