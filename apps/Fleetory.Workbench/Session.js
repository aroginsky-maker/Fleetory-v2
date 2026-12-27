'use strict';

const sessionKey = 'fleetory-workbench';
const sessionNonce = (() => {
    const fragment = location.hash.slice(1);
    if (fragment) history.replaceState(null, '', '/');
    try {
        if (/^[0-9a-f]{64}$/.test(fragment)) sessionStorage.setItem(sessionKey, fragment);
        return sessionStorage.getItem(sessionKey) || '';
    } catch {
        return fragment;
    }
})();

async function request(path, body) {
    if (!sessionNonce) throw new Error('Для подключения запустите Fleetory.Workbench на компьютере.');
    const headers = { 'X-Fleetory-Session': sessionNonce };
    const options = { method: 'GET', headers, redirect: 'error', cache: 'no-store', credentials: 'omit' };
    if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        options.method = 'POST';
        options.body = JSON.stringify(body);
    }
    let response;
    try {
        response = await fetch(path, options);
    } catch {
        throw new Error('Нет связи с Fleetory. Проверьте, что приложение открыто, и обновите данные.');
    }
    if (response.status === 403) throw new Error('Сеанс завершён. Откройте окно из приложения Fleetory.');
    const data = await response.json().catch(() => null);
    if (!response.ok || !data) {
        const reason = data?.message || 'Не удалось выполнить запрос. Обновите данные и попробуйте ещё раз.';
        const error = new Error(reason);
        error.status = response.status;
        throw error;
    }
    return data;
}

async function stopWorkbench() {
    await request('/api/stop', {});
    try { sessionStorage.removeItem(sessionKey); } catch { /* Session storage disabled. */ }
    document.body.textContent = 'Fleetory остановлен. Данные сохранены на этом компьютере. Можно закрыть вкладку.';
}
