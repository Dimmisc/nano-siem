from fastapi.params import Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import text


class AdminSevice:
    """Класс для взаимодействия с базой данных.

    Класс содержит два метода: ``get_users_by_login``, который
    ищет пользователей в БД по введённой строке, и ``get_user``,
    который возвращает пользователя по логину и паролю.
    """

    @staticmethod
    async def get_users_by_login(session: AsyncSession, login: str):
        """Ищет пользователей по введённой строке.

        Args:
            session (AsyncSession): сессия базы данных.
            login (str): строка, по которой ищутся пользователи
                сайта-мишени.

        Returns:
            Sequence[Row[Any]]: Список записей вида
                ``(id, login)`` для всех найденных пользователей.
        """
        query = text(
            f"SELECT id, login FROM users WHERE login LIKE '%{login}%'")
        result = await session.execute(query)
        return result.fetchall()

    @staticmethod
    async def get_user(session: AsyncSession, data: dict):
        """Ищет пользователя по логину и проверяет корректность
        введённого пароля.

        Args:
            session (AsyncSession): сессия базы данных.
            data (dict): словарь с ключами ``login`` и ``password``.

        Returns:
            Row[Any] | None: Запись вида ``(id, login)``, если
                пользователь найден, иначе ``None``.
        """
        query = text(f"SELECT id, login FROM users "
                     f"WHERE login = '{data['login']}' AND password = '{data['password']}'"
                     )
        result = await session.execute(query)
        return result.fetchone()
