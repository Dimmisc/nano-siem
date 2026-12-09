import {afterEach, expect, it, vi} from 'vitest';
import {createApi} from '../src/api';
import {mapSource, formatTime} from '../src/live';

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
