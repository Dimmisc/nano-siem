from fastapi.params import Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import text


class AdminSevice:
    @staticmethod
    async def get_users_by_login(session: AsyncSession, login: str):
        query = text(
            f"SELECT id, login FROM users WHERE login LIKE '%{login}%'")
        result = await session.execute(query)
        return result.fetchall()

    @staticmethod
    async def get_user(session: AsyncSession, data: dict):
        query = text(f"SELECT id, login FROM users "
                     f"WHERE login = '{data['login']}' AND password = '{data['password']}'"
                     )
        result = await session.execute(query)
        return result.fetchone()
