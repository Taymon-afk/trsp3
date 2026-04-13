from pydantic import BaseModel
from typing import Optional


# Модели для задания 6.2
class UserBase(BaseModel):
    username: str


class User(UserBase):
    password: str


class UserInDB(UserBase):
    hashed_password: str


# Модели для Todo (задание 8.2)
class TodoCreate(BaseModel):
    title: str
    description: str


class TodoUpdate(BaseModel):
    title: str
    description: str
    completed: bool


class Todo(TodoCreate):
    id: int
    completed: bool = False


# Модели для JWT
class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"