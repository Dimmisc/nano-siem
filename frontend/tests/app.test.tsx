/**
 * @vitest-environment jsdom
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { App } from '../src/main';
import type { DashboardProvider } from '../src/model';

const provider: DashboardProvider = {
  async getDashboard() {
    return {
      totalEvents: 10,
      totalAlerts: 1,
      critical: 1,
      sources: ['Nginx', 'SSH'],
      newAlerts: 1,
      acknowledged: 0,
      timeline: [
        { label: '-4h', count: 4 },
        { label: 'Now', count: 6 }
      ],
      distribution: [
        { type: 'SQL Injection', count: 1 }
      ],
      recent: []
    };
  }
};

beforeEach(async () => {
  render(<App provider={provider} />);
  await screen.findByText('Получено событий');
});

afterEach(cleanup);

describe('Nano-SIEM interface', () => {
  it('renders dashboard', () => {
    expect(
      screen.getByRole('heading', {
        name: 'Обзор безопасности'
      })
    ).toBeTruthy();
  });

  it('opens events page', () => {
    fireEvent.click(
      screen.getByRole('button', { name: 'События' })
    );

    expect(
      screen.getByRole('heading', { name: 'События' })
    ).toBeTruthy();
  });

  it('filters events by IP address', () => {
    fireEvent.click(
      screen.getByRole('button', { name: 'События' })
    );

    fireEvent.change(
      screen.getByPlaceholderText('Поиск по ID, IP или описанию'),
      { target: { value: '192.0.2.40' } }
    );

    expect(screen.getByText('EVT-0124')).toBeTruthy();
    expect(screen.queryByText('EVT-0123')).toBeNull();
  });
});
describe('Nano-SIEM advanced checks', () => {
  it('filters events by SSH source', () => {
    fireEvent.click(
      screen.getByRole('button', { name: 'События' })
    );

    fireEvent.change(screen.getByRole('combobox'), {
      target: { value: 'SSH' }
    });

    expect(screen.getByText('EVT-0123')).toBeTruthy();
    expect(screen.queryByText('EVT-0124')).toBeNull();
  });

  it('filters critical events', () => {
    fireEvent.click(
      screen.getByRole('button', { name: 'События' })
    );

    fireEvent.click(
      screen.getByRole('checkbox', {
        name: 'Только критические'
      })
    );

    expect(screen.getByText('EVT-0124')).toBeTruthy();
    expect(screen.getByText('EVT-0121')).toBeTruthy();
    expect(screen.queryByText('EVT-0123')).toBeNull();
  });

  it('opens alerts page', () => {
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Предупреждения'
      })
    );

    expect(
      screen.getByRole('heading', {
        name: 'Предупреждения'
      })
    ).toBeTruthy();
  });

  it('opens alert details', () => {
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Предупреждения'
      })
    );

    fireEvent.click(screen.getByText('ALT-0248'));

    expect(screen.getByRole('dialog')).toBeTruthy();
  });

  it('closes alert details', () => {
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Предупреждения'
      })
    );

    fireEvent.click(screen.getByText('ALT-0248'));
    fireEvent.click(screen.getByText('Закрыть', {
      exact: true
    }));

    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('handles unknown search queries', () => {
    fireEvent.click(
      screen.getByRole('button', { name: 'События' })
    );

    fireEvent.change(
      screen.getByPlaceholderText(
        'Поиск по ID, IP или описанию'
      ),
      { target: { value: 'UNKNOWN-EVENT-9999' } }
    );

    expect(screen.queryByText('EVT-0124')).toBeNull();
    expect(screen.queryByText('EVT-0123')).toBeNull();
  });
});
describe('Nano-SIEM alerts checks', () => {
  it('filters new alerts', () => {
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Предупреждения'
      })
    );

    const option = screen.getByRole('option', {
      name: 'Новые'
    }) as HTMLOptionElement;

    fireEvent.change(option.closest('select')!, {
      target: { value: option.value }
    });

    expect(screen.getByText('ALT-0248')).toBeTruthy();
    expect(screen.getByText('ALT-0247')).toBeTruthy();
    expect(screen.getByText('ALT-0245')).toBeTruthy();
    expect(screen.getByText('ALT-0243')).toBeTruthy();
    expect(screen.queryByText('ALT-0246')).toBeNull();
    expect(screen.queryByText('ALT-0244')).toBeNull();
  });

  it('opens all alerts from dashboard', () => {
    fireEvent.click(
      screen.getByRole('button', {
        name: /Все предупреждения/
      })
    );

    expect(
      screen.getByRole('heading', {
        name: 'Предупреждения'
      })
    ).toBeTruthy();
  });
});