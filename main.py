import secrets
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import random

from config import settings
from database import init_db, get_db_connection, db_session
from models import User, TodoCreate, TodoUpdate, Todo, LoginRequest, TokenResponse
from auth import (
    authenticate_user_basic, get_password_hash, verify_password,
    create_jwt_token, get_current_user, authenticate_user_from_sqlite,
    fake_users_db, pwd_context, security_basic
)
from rbac import Role, set_user_role, has_permission, require_role, user_roles

# Настройка rate limiter
limiter = Limiter(key_func=get_remote_address)
app = FastAPI(title="Server Applications API")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# In-memory хранилище для Todo (задание 8.2)
todos_db = {}
todo_counter = 1


# ========== Настройка документации в зависимости от режима ==========
def setup_documentation():
    """Настройка документации API в зависимости от режима окружения"""
    if settings.MODE == "PROD":
        # В PROD режиме полностью скрываем документацию
        app.docs_url = None
        app.redoc_url = None
        app.openapi_url = None
    elif settings.MODE == "DEV":
        # В DEV режиме защищаем /docs базовой аутентификацией
        # /redoc скрываем
        app.redoc_url = None
        
        # Сохраняем оригинальные URL
        original_docs_url = app.docs_url
        original_openapi_url = app.openapi_url
        
        # Временно отключаем стандартные эндпоинты
        app.docs_url = None
        app.openapi_url = None
        
        # Создаем защищенные эндпоинты
        async def protected_docs(request: Request, credentials: HTTPBasicCredentials = Depends(security_basic)):
            # Проверка учетных данных для документации
            correct_username = settings.DOCS_USER
            correct_password = settings.DOCS_PASSWORD
            
            if not secrets.compare_digest(credentials.username, correct_username) or \
               not secrets.compare_digest(credentials.password, correct_password):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid credentials",
                    headers={"WWW-Authenticate": "Basic"},
                )
            
            # Возвращаем HTML документации
            from fastapi.openapi.docs import get_swagger_ui_html
            return get_swagger_ui_html(openapi_url="/openapi.json", title=app.title)
        
        async def protected_openapi(request: Request, credentials: HTTPBasicCredentials = Depends(security_basic)):
            # Проверка учетных данных
            correct_username = settings.DOCS_USER
            correct_password = settings.DOCS_PASSWORD
            
            if not secrets.compare_digest(credentials.username, correct_username) or \
               not secrets.compare_digest(credentials.password, correct_password):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid credentials",
                    headers={"WWW-Authenticate": "Basic"},
                )
            
            # Возвращаем OpenAPI схему
            from fastapi.openapi.utils import get_openapi
            return JSONResponse(get_openapi(title=app.title, version=app.version, routes=app.routes))
        
        # Добавляем защищенные эндпоинты
        app.add_api_route("/docs", protected_docs, methods=["GET"], include_in_schema=False)
        app.add_api_route("/openapi.json", protected_openapi, methods=["GET"], include_in_schema=False)
    else:
        # Недопустимое значение MODE
        raise ValueError(f"Invalid MODE value: {settings.MODE}. Must be DEV or PROD")


# ========== Задание 6.1 и 6.2 ==========
@app.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("1/minute")  # Rate limiting для регистрации
async def register(request: Request, user: User):
    """Регистрация нового пользователя"""
    if user.username in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists"
        )
    
    hashed_password = get_password_hash(user.password)
    fake_users_db[user.username] = {
        "username": user.username,
        "hashed_password": hashed_password
    }
    
    # Установка роли по умолчанию (для RBAC)
    set_user_role(user.username, Role.USER)
    
    return {"message": "New user created"}


@app.get("/login-basic")
async def login_basic(user: dict = Depends(authenticate_user_basic)):
    """Логин через Basic Auth (задание 6.2)"""
    return {"message": f"Welcome, {user['username']}!"}


# ========== Задание 6.4 и 6.5 (JWT) ==========
@app.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")  # Rate limiting для логина
async def login(request: Request, login_data: LoginRequest):
    """Логин с получением JWT токена"""
    # Поиск пользователя в fake_users_db (для JWT задания)
    user = fake_users_db.get(login_data.username)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    if not verify_password(login_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization failed"
        )
    
    # Генерация JWT токена
    access_token = create_jwt_token(login_data.username)
    
    return {"access_token": access_token, "token_type": "bearer"}


@app.get("/protected_resource")
async def protected_resource(current_user: dict = Depends(get_current_user)):
    """Защищенный ресурс с JWT аутентификацией"""
    return {"message": "Access granted"}


# ========== Задание 7.1 (RBAC) ==========
@app.post("/admin/resource")
async def create_resource(current_user: dict = Depends(has_permission("create"))):
    """Создание ресурса - только для администраторов"""
    return {"message": f"Resource created by {current_user['username']}"}


@app.get("/user/resource")
async def read_resource(current_user: dict = Depends(has_permission("read"))):
    """Чтение ресурса - для пользователей и администраторов"""
    return {"message": f"Resource read by {current_user['username']}"}


@app.put("/user/resource")
async def update_resource(current_user: dict = Depends(has_permission("update"))):
    """Обновление ресурса - для пользователей и администраторов"""
    return {"message": f"Resource updated by {current_user['username']}"}


@app.delete("/admin/resource")
async def delete_resource(current_user: dict = Depends(has_permission("delete"))):
    """Удаление ресурса - только для администраторов"""
    return {"message": f"Resource deleted by {current_user['username']}"}


@app.get("/guest/resource")
async def guest_resource(current_user: dict = Depends(get_current_user)):
    """Гостевой доступ - только чтение"""
    username = current_user["username"]
    user_role = user_roles.get(username, Role.GUEST)
    if user_role == Role.GUEST:
        return {"message": f"Guest read-only access for {username}"}
    raise HTTPException(status_code=403, detail="Access denied")


# Эндпоинт для установки роли пользователя (только для тестирования)
@app.post("/set-role/{username}/{role}")
async def set_role(username: str, role: Role):
    """Установка роли пользователя (только для тестирования)"""
    if username not in fake_users_db:
        raise HTTPException(404, "User not found")
    set_user_role(username, role)
    return {"message": f"Role for {username} set to {role}"}


# ========== Задание 8.1 (SQLite регистрация) ==========
@app.post("/register-sqlite", status_code=status.HTTP_201_CREATED)
async def register_sqlite(user: User):
    """Регистрация пользователя в SQLite БД"""
    with db_session() as conn:
        cursor = conn.cursor()
        
        # Проверка существования пользователя
        cursor.execute("SELECT id FROM users WHERE username = ?", (user.username,))
        if cursor.fetchone():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="User already exists"
            )
        
        # Вставка нового пользователя (пароль в открытом виде для задания 8.1)
        cursor.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (user.username, user.password)
        )
    
    return {"message": "User registered successfully!"}


# ========== Задание 8.2 (CRUD Todo) ==========
@app.post("/todos", response_model=Todo, status_code=status.HTTP_201_CREATED)
async def create_todo(todo: TodoCreate):
    """Создание нового Todo"""
    global todo_counter
    new_todo = Todo(
        id=todo_counter,
        title=todo.title,
        description=todo.description,
        completed=False
    )
    todos_db[todo_counter] = new_todo
    todo_counter += 1
    return new_todo


@app.get("/todos/{todo_id}", response_model=Todo)
async def get_todo(todo_id: int):
    """Получение Todo по ID"""
    todo = todos_db.get(todo_id)
    if not todo:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Todo not found"
        )
    return todo


@app.put("/todos/{todo_id}", response_model=Todo)
async def update_todo(todo_id: int, todo_update: TodoUpdate):
    """Обновление Todo"""
    todo = todos_db.get(todo_id)
    if not todo:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Todo not found"
        )
    
    updated_todo = Todo(
        id=todo_id,
        title=todo_update.title,
        description=todo_update.description,
        completed=todo_update.completed
    )
    todos_db[todo_id] = updated_todo
    return updated_todo


@app.delete("/todos/{todo_id}")
async def delete_todo(todo_id: int):
    """Удаление Todo"""
    if todo_id not in todos_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Todo not found"
        )
    
    del todos_db[todo_id]
    return {"message": "Todo deleted successfully"}


# ========== Инициализация приложения ==========
@app.on_event("startup")
async def startup_event():
    """Инициализация при старте"""
    init_db()  # Создание таблицы users
    setup_documentation()  # Настройка документации
    
    # Добавление тестового администратора для RBAC
    if "admin" not in fake_users_db:
        fake_users_db["admin"] = {
            "username": "admin",
            "hashed_password": get_password_hash("admin123")
        }
        set_user_role("admin", Role.ADMIN)
    
    if "test_user" not in fake_users_db:
        fake_users_db["test_user"] = {
            "username": "test_user",
            "hashed_password": get_password_hash("test123")
        }
        set_user_role("test_user", Role.USER)


@app.get("/")
async def root():
    """Корневой эндпоинт"""
    return {
        "message": "Server Applications API",
        "mode": settings.MODE,
        "docs_available": settings.MODE == "DEV"
    }