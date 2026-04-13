from enum import Enum
from fastapi import HTTPException, status, Depends
from typing import List, Dict, Set
from auth import get_current_user


class Role(str, Enum):
    ADMIN = "admin"
    USER = "user"
    GUEST = "guest"


# Определение разрешений для каждой роли
class Permissions:
    # CRUD операции
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"


# Маппинг ролей на разрешения
ROLE_PERMISSIONS: Dict[Role, Set[str]] = {
    Role.ADMIN: {Permissions.CREATE, Permissions.READ, Permissions.UPDATE, Permissions.DELETE},
    Role.USER: {Permissions.READ, Permissions.UPDATE},
    Role.GUEST: {Permissions.READ},
}

# In-memory хранилище ролей пользователей
user_roles: Dict[str, Role] = {}


def has_permission(required_permission: str):
    """
    Декоратор для проверки разрешений пользователя
    """
    async def permission_dependency(current_user: dict = Depends(get_current_user)):
        username = current_user["username"]
        user_role = user_roles.get(username, Role.GUEST)
        
        if required_permission not in ROLE_PERMISSIONS.get(user_role, set()):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"User with role '{user_role}' does not have permission '{required_permission}'"
            )
        return current_user
    
    return permission_dependency


def require_role(required_role: Role):
    """
    Декоратор для проверки конкретной роли
    """
    async def role_dependency(current_user: dict = Depends(get_current_user)):
        username = current_user["username"]
        user_role = user_roles.get(username, Role.GUEST)
        
        if user_role != required_role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Required role: {required_role}, but user has: {user_role}"
            )
        return current_user
    
    return role_dependency


def set_user_role(username: str, role: Role):
    """Установка роли пользователя"""
    user_roles[username] = role