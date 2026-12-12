# Frontend integration — Nano-SIEM

## Technologies

React, TypeScript, Vite, REST API, WebSocket.

## Application modes

Demo mode is used when VITE_API_URL is not configured.
Live mode connects the interface to the backend API.

## API endpoints

- GET /api/v1/endpoints/events
- GET /api/v1/endpoints/alerts
- PATCH /api/v1/endpoints/alerts/{id}/ack
- WebSocket /ws/alerts

## Live mode

PowerShell example:

    $env:VITE_API_URL = "http://localhost:8000"
    npm.cmd run dev

The backend must be running at the specified address.

## Features

- Loading events and security alerts.
- Data transformation for the dashboard.
- Real-time alert notifications.
- Automatic WebSocket reconnection.
- Periodic data refresh.
- Alert acknowledgement.

## Build

    npm run build


## Limitations

Dashboard statistics are calculated from the API sample.
Full integration testing is required.

## Author

Nikita (PROV1DERGG)
