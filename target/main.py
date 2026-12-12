from pathlib import Path
from fastapi.concurrency import asynccontextmanager
from fastapi.params import Depends
from typing_extensions import Annotated
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi import Body, FastAPI, Form, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from database.core.session import create_db_and_tables
from settings import settings
from database.services.admin_service import AdminSevice
from dependencies import get_db_session

BASE_DIR = Path(__file__).parent
DbSession = Annotated[AsyncSession, Depends(get_db_session)]


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Управляет жизненным циклом приложения,
    инициализируя БД при запуске."""
    await create_db_and_tables()
    yield

app = FastAPI(title="Login target", lifespan=lifespan)

# пока здесь один эндпоинт-заглушка, который сверяет переданный логи и пароль с локальнйо записью из файла .env.example
# скоро добавим полноценную бд для sql-уязвимостей


@app.post("/api/login")
async def login(session: DbSession,
                login: str = Form(min_length=1),
                password: str = Form(min_length=1),
                ) -> dict[str, str]:
    """Эндпоинт для входа пользователя в аккаунт.

    Запрашивает из БД пользователя по логину и паролю
    через ``AdminSevice``.

    Args:
        session (DbSession): Активная асинхронная сессия базы данных.
            Получаем с помощью ``Depends`` от функции
            ``get_db_session``.
        login (str): Введённый пользователем логин.
        password (str): Введённый пользователем пароль.

    Returns:
        dict[str, str]: Словарь с сообщением об успешном входе, если
            пользователь с указанными данными найден.

    Raises:
        HTTPException: Если пользователь ввёл неверный логин или пароль.
    """
    # if login != settings.USER_LOGIN or password != settings.USER_PASS:
    #     raise HTTPException(
    #         status_code=401, detail="Неверный логин или пароль")
    res_user = await AdminSevice.get_user(
        session, {"login": login, "password": password})
    if res_user is None:
        raise HTTPException(
            status_code=401, detail="Неверный логин или пароль")

    return {"message": "Вход выполнен успешно"}


@app.get("/api/search")
async def search_users(session: DbSession, login: Annotated[str, Query(min_length=1)]):
    """Эндпоинт для поиска пользователей по логину.

    Запрашивает из БД пользователей, чей логин включает в
    себя переданную подстроку ``login``. Для получения
    данных используется класс ``AdminSevice``.

    Args:
        session (DbSession): Активная асинхронная сессия базы данных.
            Получаем с помощью ``Depends`` от функции
            ``get_db_session``.
        login (str): Подстрока для поиска по логину пользователя.

    Returns:
        dict[str, list[dict[str, Any]]]: Словарь с ключом ``"users"``,
            содержащий список словарей с данными
            найденных пользователей.
    """
    output = await AdminSevice.get_users_by_login(session, login)
    converted_output = [dict(result._mapping) for result in output]
    return {"users": converted_output}
app2 = FastAPI(title="Logs target")


@app2.post("/api2/logs")
def log_parser(hostname: Annotated[str, Body()], source: Annotated[str, Body()], logs: list[str]):
    if source == "nginx":
        with open(BASE_DIR / "static" / "nginx_logs.txt", "a") as f:
            for log in logs:
                f.write(f"{hostname} {log}\n")
    else:
        with open(BASE_DIR / "static" / "ssh_logs.txt", "a") as f:
            for log in logs:
                f.write(f"{hostname} {log}\n")
    return {"message": "Логи успешно записаны"}


# скоро будем использовать для сканирования уязвимостей
app.mount("/", StaticFiles(directory=BASE_DIR /
          "static", html=True), name="static")
