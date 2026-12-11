export type EventSource =
    'nginx_access' | 'nginx_error' | 'ssh_auth';

export type RuleId =
    'SSH_BRUTEFORCE' |
    'SSH_COMPROMISE' |
    'WEB_SCAN' |
    'VULN_PATH' |
    'SQLI';

export interface ApiEvent {
    id: string;
    ts: string;
    source: EventSource;
    event_type?: string;
    host: string;
    src_ip: string;
    raw: string;
    dedup_key: string;
    method: string | null;
    path: string | null;
    query: string | null;
    status: number | null;
    bytes: number | null;
    user_agent: string | null;
    referer: string | null;
    created_at: string;
}

export interface ApiAlert {
    id: string;
    rule_id: RuleId;
    severity: 'low' | 'medium' | 'high' | 'critical';
    src_ip: string;
    title: string;
    description: string | null;
    count: number;
    event_ids: string[];
    status: 'new' | 'ack';
    first_seen: string;
    last_seen: string;
    created_at: string;
}

export function createApi(baseUrl: string) {
    const base = new URL(baseUrl);

    async function request<T>(
        path: string,
        options?: RequestInit
    ): Promise<T> {
        const response = await fetch(
            new URL(path, base),
            options
        );

        if (!response.ok) {
            throw new Error(`API error: ${response.status}`);
        }

        return response.json() as Promise<T>;
    }

    return {
        getEvents(limit = 200, offset = 0) {
            const params = new URLSearchParams({
                limit: String(limit),
                offset: String(offset)
            });

            return request<ApiEvent[]>(
                `/api/v1/endpoints/events?${params}`
            );
        },

        getAlerts() {
            return request<ApiAlert[]>(
                '/api/v1/endpoints/alerts'
            );
        },

        acknowledgeAlert(id: string) {
            return request<{status: string; id: string}>(
                `/api/v1/endpoints/alerts/${encodeURIComponent(id)}/ack`,
                {method: 'PATCH'}
            );
        },

        connectAlerts(onUpdate: () => void) {
            const url = new URL('/ws/alerts', base);

            url.protocol =
                base.protocol === 'https:' ? 'wss:' : 'ws:';

            const socket = new WebSocket(url);

            socket.addEventListener('message', onUpdate);

            return socket;
        }
    };
}
