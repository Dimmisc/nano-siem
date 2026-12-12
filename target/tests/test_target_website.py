
from httpx import AsyncClient
import pytest


@pytest.mark.asyncio
async def test_login_succeeds(client: AsyncClient):
    response = await client.post(
        "/api/login",
        data={"login": "test_user", "password": "test_password"},
    )

    assert response.status_code == 200
    assert response.json() == {"message": "Вход выполнен успешно"}


@pytest.mark.asyncio
async def test_login_rejects_wrong_password(client: AsyncClient):
    response = await client.post(
        "/api/login",
        data={"login": "test_user", "password": "wrong_password"},
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Неверный логин или пароль"}


@pytest.mark.asyncio
async def test_incorrect_login(client: AsyncClient):
    response = await client.post(
        "/api/login",
        data={"login": "unknown_user", "password": "test_password"},
    )

    assert response.status_code == 401
    assert response.json() == {"detail": "Неверный логин или пароль"}


@pytest.mark.asyncio
async def test_require_login(client: AsyncClient):
    response = await client.post(
        "/api/login",
        data={"password": "test_password"},
    )

    assert response.status_code == 422

@pytest.mark.asyncio
async def test_login_empty(client: AsyncClient):
    response = await client.post(
        "/api/login",
        data={"login": "", "password": ""},
    )

    assert response.status_code == 422