/**
 * API Service for communicating with the SOC Copilot Flask backend.
 * In development, uses the Vite proxy (/api/* → http://127.0.0.1:5001/*).
 * In production (Vercel), uses VITE_API_URL pointing directly to the Render backend.
 */

// In dev: VITE_API_URL is undefined → use /api (Vite proxy strips /api before hitting Flask).
// In prod: VITE_API_URL = Render URL → Flask routes are at /upload, /parse, etc. (no /api prefix).
const API_BASE = import.meta.env.VITE_API_URL || '/api';

/* ---------------------------------------------------------------------------
 * Authentication (security fix F1)
 * The backend issues a signed, time-limited token at /auth/login. It is sent as
 * "Authorization: Bearer <token>" on every request. It is kept in sessionStorage,
 * which is cleared when the tab closes, and never in a cookie (so no CSRF).
 * ------------------------------------------------------------------------- */
const SESSION_KEY = 'soc_copilot_session';
export const AUTH_EXPIRED_EVENT = 'soc-copilot-auth-expired';

export function getSession() {
  try {
    return JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null');
  } catch {
    return null;
  }
}

export function clearSession() {
  sessionStorage.removeItem(SESSION_KEY);
}

function authHeaders(extra = {}) {
  const session = getSession();
  return session?.token ? { ...extra, Authorization: `Bearer ${session.token}` } : extra;
}

function handleUnauthorized(status) {
  if (status === 401) {
    clearSession();
    window.dispatchEvent(new Event(AUTH_EXPIRED_EVENT));
  }
}

export async function login(username, password) {
  const response = await fetch(`${API_BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || `Login failed with status ${response.status}`);
  }
  const session = { token: data.token, username: data.username, role: data.role };
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  return session;
}

export function logout() {
  clearSession();
}

async function postJson(path, payload, label) {
  const response = await fetch(`${API_BASE}${path}`, {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    handleUnauthorized(response.status);
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.error || `${label} failed with status ${response.status}`);
  }
  return response.json();
}

export async function uploadLogFile(file, onUploadProgress) {
  const formData = new FormData();
  formData.append('file', file);

  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${API_BASE}/upload`);
    const session = getSession();
    if (session?.token) {
      xhr.setRequestHeader('Authorization', `Bearer ${session.token}`);
    }

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && typeof onUploadProgress === 'function') {
        const percent = Math.round((event.loaded / event.total) * 100);
        onUploadProgress(percent);
      }
    };

    xhr.onload = async () => {
      let responseData = {};
      try {
        responseData = JSON.parse(xhr.responseText || '{}');
      } catch {
        responseData = {};
      }

      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(responseData);
      } else {
        handleUnauthorized(xhr.status);
        reject(new Error(responseData.error || `Upload failed with status ${xhr.status}`));
      }
    };

    xhr.onerror = () => {
      reject(new Error('Upload failed due to a network error.'));
    };

    xhr.send(formData);
  });
}

export async function parseLogFile(file) {
  const formData = new FormData();
  formData.append('file', file);

  const response = await fetch(`${API_BASE}/parse`, {
    method: 'POST',
    headers: authHeaders(),
    body: formData,
  });

  if (!response.ok) {
    handleUnauthorized(response.status);
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.error || `Parsing failed with status ${response.status}`);
  }

  return response.json();
}

export async function extractIOCs(parsedLogs) {
  return postJson('/ioc', parsedLogs, 'IOC extraction');
}

export async function analyzeThreats(parsedLogs, iocs = null) {
  const payload = {
    logs: parsedLogs,
  };
  if (iocs) {
    payload.iocs = iocs;
  }

  return postJson('/analyze', payload, 'Threat analysis');
}

export async function generateReport(analysis, parsedLogs = null) {
  const payload = {
    analysis: analysis,
  };
  if (parsedLogs) {
    payload.logs = parsedLogs;
  }

  return postJson('/report', payload, 'Report generation');
}

export async function runIncidentWorkflow(file, onProgress) {
  const notifyProgress = (message, percent) => {
    if (typeof onProgress === 'function') {
      onProgress({ message, percent });
    }
  };

  notifyProgress('Uploading security log...', 5);
  const upload = await uploadLogFile(file, (uploadPercent) => {
    notifyProgress(`Uploading security log... ${uploadPercent}%`, Math.max(5, Math.min(25, Math.round(uploadPercent * 0.25))));
  });

  notifyProgress('Upload complete. Parsing uploaded log events...', 35);
  const parsedLogs = await parseLogFile(file);
  if (!Array.isArray(parsedLogs) || parsedLogs.length === 0) {
    throw new Error('Logs were parsed but no events were found.');
  }

  notifyProgress('Extracting indicators of compromise...', 55);
  const extractedIocs = await extractIOCs(parsedLogs);

  notifyProgress('Running AI threat analysis...', 75);
  const threatAnalysis = await analyzeThreats(parsedLogs, extractedIocs);

  notifyProgress('Generating incident report...', 90);
  const incidentReport = await generateReport(threatAnalysis, parsedLogs);
  notifyProgress('Incident report ready.', 100);

  return {
    upload,
    parsedLogs,
    extractedIocs,
    threatAnalysis,
    incidentReport,
  };
}
