import type {DashboardData} from './model';
import type {ApiEvent, ApiAlert, RuleId} from './api';
import {createApi} from './api';
import type {AttackType} from './model';

export const ruleNames: Record<RuleId, string> = {
    SSH_BRUTEFORCE: 'Подбор пароля SSH',
    SSH_COMPROMISE: 'Компрометация SSH',
    WEB_SCAN: 'Сканирование сайта',
    VULN_PATH: 'Запрос уязвимого пути',
    SQLI: 'SQL-инъекция'
};

export function formatTime(value: string): string {
    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
        return '—';
    }

    return date.toISOString()
        .slice(0, 19)
        .replace('T', ' ');
}

export function mapSource(source: string): string {
    if (source === 'ssh_auth') {
        return 'SSH';
    }

    if (source.startsWith('nginx')) {
        return 'Nginx';
    }

    return source;
}

export function mapEvent(event: ApiEvent) {
    return {
        id: event.id,
        time: formatTime(event.ts),
        source: mapSource(event.source),
        ip: event.src_ip,
        action: [event.method, event.path]
            .filter(Boolean).join(' ') || event.source,
        result: event.source === 'ssh_auth'
            ? ({
                ssh_auth_success: 'Успешный вход',
                ssh_auth_failure: 'Ошибка входа',
                ssh_invalid_user: 'Неизвестный пользователь',
                ssh_disconnect: 'Отключение'
            } as Record<string, string>)[event.event_type ?? '']
                ?? 'Не определён'
            : event.status?.toString() ?? '—',
        severity: 'unknown' as const,
        raw: event.raw
    };
}

const attackTypes: Record<RuleId, AttackType> = {
    SSH_BRUTEFORCE: 'SSH Brute Force',
    SSH_COMPROMISE: 'SSH Compromise',
    WEB_SCAN: 'Web Scan',
    VULN_PATH: 'Vulnerable Path',
    SQLI: 'SQL Injection'
};

export function mapAlert(alert: ApiAlert) {
    return {
        id: alert.id,
        type: attackTypes[alert.rule_id],
        title: ruleNames[alert.rule_id] ?? alert.title,
        description: alert.description,
        ip: alert.src_ip,
        severity: alert.severity,
        count: alert.count,
        status: alert.status,
        time: formatTime(alert.last_seen)
    };
}


export async function loadLiveData(baseUrl: string) {
    const api = createApi(baseUrl);
    const cutoff = Date.now() - 86400000;

    async function getRecentEvents() {
        const events = new Map<string, ApiEvent>();
        const limit = 500;

        for (let offset = 0; ; offset += limit) {
            const page = await api.getEvents(limit, offset);
            const previousSize = events.size;

            for (const event of page) {
                events.set(event.id, event);
            }

            if (page.length < limit ||
                page.some(e => Date.parse(e.ts) < cutoff)) {
                break;
            }

            if (events.size === previousSize) {
                throw new Error('Event pagination did not advance');
            }
        }

        return [...events.values()];
    }

    const [rawEvents, rawAlerts] = await Promise.all([
        getRecentEvents(),
        api.getAlerts()
    ]);

    const sources = new Map(
        rawEvents.map(e => [e.id, mapSource(e.source)] as const)
    );

    const events = rawEvents.map(mapEvent);

    const alerts = rawAlerts.map(a => {
        const linked = [...new Set(
            a.event_ids.map(id => sources.get(id)).filter(Boolean)
        )];

        return {
            ...mapAlert(a),
            source: linked.length === 1
                ? linked[0]!
                : linked.length > 1
                    ? 'Несколько источников'
                    : 'Не определён'
        };
    });

    const now = Date.now();
    const start = now - 86400000;

    const inPeriod = (value: string) => {
        const time = Date.parse(value);
        return time >= start && time <= now;
    };

    const periodEvents = rawEvents.filter(e => inPeriod(e.ts));
    const periodAlerts = alerts.filter((_, i) =>
        inPeriod(rawAlerts[i].created_at)
    );

    const timeline = Array.from({length: 6}, (_, i) => ({
        label: `−${24 - i * 4} ч`,
        count: periodEvents.filter(e =>
            Math.min(5, Math.floor(
                (Date.parse(e.ts) - start) / 14400000
            )) === i
        ).length
    }));

    const counts = new Map<AttackType, number>();

    for (const alert of periodAlerts) {
        counts.set(alert.type, (counts.get(alert.type) ?? 0) + alert.count);
    }

    const dashboard: DashboardData = {
        totalEvents: periodEvents.length,
        totalAlerts: periodAlerts.length,
        critical: periodAlerts.filter(a =>
            a.severity === 'critical'
        ).length,
        sources: [...new Set(periodEvents.map(e =>
            mapSource(e.source)
        ))],
        newAlerts: periodAlerts.filter(a => a.status === 'new').length,
        acknowledged: periodAlerts.filter(a => a.status === 'ack').length,
        timeline,
        distribution: Array.from(counts, ([type, count]) => ({
            type, count
        })),
        recent: periodAlerts.slice(0, 3)
    };

    return {events, alerts, dashboard};
}
