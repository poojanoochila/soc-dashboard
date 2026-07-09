export function normalizeApiUrl(raw = '') {
  return raw.trim().replace(/\/+$|\s+/g, '');
}

async function parseApiError(response) {
  let detail = response.statusText || 'API error';
  try {
    const body = await response.json();
    if (body && body.detail) {
      detail = body.detail;
    }
  } catch (err) {
    // Ignore parse failures
  }
  return detail;
}

export async function postLogin(apiUrl, username, password) {
  const url = `${apiUrl}/auth/token`;
  const body = new URLSearchParams();
  body.append('username', username);
  body.append('password', password);

  const response = await fetch(url, {
    method: 'POST',
    body,
  });

  if (!response.ok) {
    const detail = await parseApiError(response);
    throw new Error(detail || 'Login failed');
  }

  return response.json();
}

export async function apiRequest(apiUrl, token, path, options = {}) {
  const headers = options.headers ? { ...options.headers } : {};
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${apiUrl}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 401) {
    throw new Error('Unauthorized');
  }

  if (!response.ok) {
    const detail = await parseApiError(response);
    throw new Error(detail || 'Request failed');
  }

  return response.json();
}
