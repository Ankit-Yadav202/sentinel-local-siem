let csrf = '';
export async function request(path, method = 'GET', data) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30000);
  try {
    const response = await fetch(`/api${path}`, {
      method, credentials: 'same-origin', signal: controller.signal,
      headers: { 'Content-Type': 'application/json', ...(method !== 'GET' ? { 'X-CSRFToken': csrf } : {}) },
      ...(data === undefined ? {} : { body: JSON.stringify(data) }),
    });
    const type = response.headers.get('content-type') || '';
    const value = type.includes('application/json') ? await response.json() : { error: `Server returned ${response.status}` };
    if (value.csrfToken) csrf = value.csrfToken;
    if (!response.ok) {
      const error = new Error(value.error || `Request failed (${response.status})`);
      error.status = response.status;
      if (response.status === 401) window.dispatchEvent(new Event('siem-session-expired'));
      throw error;
    }
    return value;
  } catch (error) {
    if (error.name === 'AbortError') throw new Error('The local server did not respond in time. Check the terminal and retry.');
    throw error;
  } finally { clearTimeout(timer); }
}
