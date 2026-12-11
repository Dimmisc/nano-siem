import {afterEach, expect, it, vi} from 'vitest';
import {createApi} from '../src/api';
import {mapSource, formatTime, mapEvent, loadLiveData} from '../src/live';

afterEach(() => {
    vi.unstubAllGlobals();
});

it('maps backend event sources', () => {
    expect(mapSource('ssh_auth')).toBe('SSH');
    expect(mapSource('nginx_access')).toBe('Nginx');
    expect(mapSource('nginx_error')).toBe('Nginx');
});

it('formats timestamps in UTC', () => {
    expect(formatTime('2026-12-07T14:00:00+03:00'))
        .toBe('2026-12-07 11:00:00');
});

it('requests events from the backend', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
        ok: true,
        json: async () => []
    });

    vi.stubGlobal('fetch', fetchMock);

    const api = createApi('http://localhost:8000');

    expect(await api.getEvents()).toEqual([]);
    expect(String(fetchMock.mock.calls[0][0]))
        .toBe('http://localhost:8000/api/v1/endpoints/events?limit=200&offset=0');
});

it('acknowledges an alert using PATCH', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
            status: 'acknowledged',
            id: 'test-id'
        })
    });

    vi.stubGlobal('fetch', fetchMock);

    const api = createApi('http://localhost:8000');
    const response = await api.acknowledgeAlert('test-id');

    expect(response.status).toBe('acknowledged');
    expect(String(fetchMock.mock.calls[0][0]))
        .toContain('/alerts/test-id/ack');
    expect(fetchMock.mock.calls[0][1].method)
        .toBe('PATCH');
});

it('handles backend HTTP errors', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
        ok: false,
        status: 503
    }));

    const api = createApi('http://localhost:8000');

    await expect(api.getAlerts())
        .rejects.toThrow('API error: 503');
});

it('uses a secure WebSocket for HTTPS', () => {
    const addEventListener = vi.fn();
    const constructor = vi.fn();

    class MockSocket {
        constructor(url: URL) {
            constructor(String(url));
        }

        addEventListener = addEventListener;
    }

    vi.stubGlobal('WebSocket', MockSocket);

    const callback = vi.fn();
    const api = createApi('https://example.test');

    api.connectAlerts(callback);

    expect(constructor)
        .toHaveBeenCalledWith('wss://example.test/ws/alerts');

    expect(addEventListener)
        .toHaveBeenCalledWith('message', callback);
});


it('maps SSH authentication results', () => {
    const event = {
        source: 'ssh_auth',
        event_type: 'ssh_auth_success',
        ts: new Date().toISOString()
    } as Parameters<typeof mapEvent>[0];

    expect(mapEvent(event).result).toBe('Успешный вход');
    expect(mapEvent({
        ...event,
        event_type: 'ssh_auth_failure'
    }).result).toBe('Ошибка входа');
});

it('loads more than 500 events using pagination', async () => {
    const now = new Date().toISOString();
    const events = Array.from({length: 501}, (_, i) => ({
        id: String(i),
        ts: now,
        source: 'ssh_auth'
    }));

    vi.stubGlobal('fetch', vi.fn(async (url: URL) => ({
        ok: true,
        json: async () => url.pathname.endsWith('/events')
            ? events.slice(
                Number(url.searchParams.get('offset')),
                Number(url.searchParams.get('offset')) + 500
            )
            : []
    })));

    const data = await loadLiveData('http://localhost:8000');
    expect(data.dashboard.totalEvents).toBe(501);
});

it('counts attack occurrences rather than groups', async () => {
    const now = new Date().toISOString();

    vi.stubGlobal('fetch', vi.fn(async (url: URL) => ({
        ok: true,
        json: async () => url.pathname.endsWith('/alerts')
            ? [{
                id: 'alert-1',
                rule_id: 'SSH_BRUTEFORCE',
                count: 11,
                severity: 'high',
                status: 'new',
                event_ids: [],
                created_at: now,
                last_seen: now
            }]
            : []
    })));

    const data = await loadLiveData('http://localhost:8000');
    expect(data.dashboard.distribution).toEqual([
        {type: 'SSH Brute Force', count: 11}
    ]);
});
