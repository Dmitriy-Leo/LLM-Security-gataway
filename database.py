from logging import error

from sqlalchemy import create_engine, DateTime, select, ForeignKey, event, JSON, UniqueConstraint, Index, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Mapped, mapped_column
from datetime import datetime, timezone, timedelta
from pathlib import Path
from math import isfinite
from sqlalchemy.exc import IntegrityError
from cryptography.fernet import Fernet
from argon2 import PasswordHasher
from dotenv import load_dotenv
from uuid import uuid4
from argon2.exceptions import VerifyMismatchError

import hashlib
import secrets
import os
import json



#       /\_/\
#      ( o.o )
#       > ^ <
#      /     \
#     (___|___)
#
#  Котик охраняет базу данных.



VALID_USER_ROLES = {"admin", "user"}

VALID_REQUEST_STATUSES = {"allowed", "blocked", "error"}

VALID_SECURITY_EVENT_ACTIONS = {"blocked", "masked", "detected"}

VALID_SECURITY_EVENT_STAGES = {"request", "response"}

def _validate_latency(value, field_name):
    if type(value) not in (int, float) or value < 0:
        raise ValueError(f"{field_name} должен быть неотрицательным числом")
    try:
        finite = isfinite(value)
    except OverflowError:
        finite = False
    if not finite:
        raise ValueError(f"{field_name} должен быть конечным числом")


def _validate_parameters(parameters):
    if not isinstance(parameters, dict):
        raise ValueError("parameters должен быть словарём")
    try:
        json.dumps(parameters, allow_nan=False)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError("parameters должен содержать данные, совместимые с JSON") from exc

#Получает ключ шифрования из файла .env и возвращает объект класса Fernet.
def _get_fernet():
    key = os.getenv("FERNET_KEY")

    if not key:
        raise RuntimeError("FERNET_KEY не задан")

    return Fernet(key.encode())

#Хэширует токен и возвращает его в 16-системе строкой
def _hash_session_token(session_token: str) -> str:
    return hashlib.sha256(session_token.encode()).hexdigest()


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
DB_PATH = Path(
    os.getenv("VEIL_DB_PATH", str(BASE_DIR / "gateway.db"))
).resolve()
DATABASE_URL = f"sqlite:///{DB_PATH.as_posix()}"


engine = create_engine(DATABASE_URL)

@event.listens_for(engine, "connect")
def enable_foreign_keys(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

SessionLocal = sessionmaker(bind=engine)
password_hasher = PasswordHasher()


class Base(DeclarativeBase):
    pass



# ==============================ТАБЛИЦА ПОЛЬЗОВАТЕЛЕЙ==============================



class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(nullable=False)
    role: Mapped[str] = mapped_column(nullable=False, default="user")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))

def create_user(user_id, username, role="user"):
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("Некорректное id пользователя")
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Некорректное имя пользователя")
    if not isinstance(role, str) or role not in VALID_USER_ROLES:
        raise ValueError("Некорректная роль пользователя")
    with SessionLocal() as session:
        existing_user = session.get(User, user_id)
        if existing_user is not None:
            return False
        else:
            user = User(id=user_id, username=username, role=role)
            try:
                session.add(user)
                session.commit()
            except IntegrityError as error:
                session.rollback()
                existing_user = session.get(User, user_id)
                if existing_user is not None:
                    return False

            return True


def get_users(user_id=None, username=None, role=None):
    with SessionLocal() as session:
        statement = select(User)
        if user_id is not None:
            statement = statement.where(User.id == user_id)
        if username is not None:
            statement = statement.where(User.username == username)
        if role is not None:
            statement = statement.where(User.role == role)
        result = session.scalars(statement)
        return result.all()




#=====================ТАБЛИЦА ДАННЫХ АВТОРИЗАЦИИ ПОЛЬЗОВАТЕЛЯ======================




class UserCredential(Base):
    __tablename__ = "user_credentials"
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        primary_key=True
    )
    login: Mapped[str] = mapped_column(
        unique=True,
        nullable=False
    )
    password_hash: Mapped[str] = mapped_column(
        nullable=False
    )

def register_user(username, password):
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Некорректное имя пользователя")

    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("Пароль должен содержать минимум 12 символов")

    username = username.strip()
    login = username.casefold()
    user_id = str(uuid4())

    with SessionLocal() as session:
        statement = select(UserCredential).where(
            UserCredential.login == login
        )
        existing_user = session.scalars(statement).first()

        if existing_user is not None:
            raise ValueError("Пользователь уже существует")

        user = User(
            id=user_id,
            username=username,
            role="user"
        )

        credential = UserCredential(
            user_id=user_id,
            login=login,
            password_hash=password_hasher.hash(password)
        )

        try:
            session.add(user)
            session.flush()
            session.add(credential)
            session.commit()

        except IntegrityError as error:
            session.rollback()
            raise ValueError(
                "Не удалось зарегистрировать пользователя"
            ) from error

        return user_id




#==========================ТАБЛИЦА СЕССИЙ ПОЛЬЗОВАТЕЛЯ===================




class UserSession(Base):
    __tablename__ = "user_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )
    token_hash: Mapped[str] = mapped_column(
        unique=True,
        nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        default=None
    )

def login_user(username, password):
    if not isinstance(username, str) or not username.strip():
        return None

    if not isinstance(password, str) or not password:
        return None

    login = username.strip().casefold()

    with SessionLocal() as session:
        statement = select(UserCredential).where(
            UserCredential.login == login
        )
        credential = session.scalars(statement).first()

        if credential is None:
            return None

        try:
            password_hasher.verify(
                credential.password_hash,
                password
            )
        except VerifyMismatchError:
            return None

        session_token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)

        user_session = UserSession(
            user_id=credential.user_id,
            token_hash=_hash_session_token(session_token),
            created_at=now,
            expires_at=now + timedelta(hours=24)
        )

        try:
            session.add(user_session)
            session.commit()

        except IntegrityError as error:
            session.rollback()
            raise RuntimeError(
                "Не удалось создать сессию"
            ) from error

        return session_token

def get_user_by_session(session_token):
    if not isinstance(session_token, str) or not session_token:
        return None

    token_hash = _hash_session_token(session_token)
    now = datetime.now(timezone.utc)

    with SessionLocal() as session:
        statement = (
            select(User)
            .join(
                UserSession,
                UserSession.user_id == User.id
            )
            .where(
                UserSession.token_hash == token_hash,
                UserSession.expires_at > now,
                UserSession.revoked_at.is_(None)
            )
        )

        user = session.scalars(statement).first()

        if user is None:
            return None

        return {
            "user_id": user.id,
            "username": user.username,
            "role": user.role
        }
def revoke_session(session_token):
    if not isinstance(session_token, str) or not session_token:
        return False

    token_hash = _hash_session_token(session_token)

    with SessionLocal() as session:
        statement = select(UserSession).where(
            UserSession.token_hash == token_hash,
            UserSession.revoked_at.is_(None)
        )

        user_session = session.scalars(statement).first()

        if user_session is None:
            return False

        user_session.revoked_at = datetime.now(timezone.utc)
        session.commit()

        return True

#=====================ТАБЛИЦА ПОДКЛЮЧЕНИЙ ПОЛЬЗОВАТЕЛЯ К МОДЕЛЯМ==========
class UserModelConnection(Base):
    __tablename__ = "user_model_connections"

    id: Mapped[int] = mapped_column(primary_key=True)

    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    model_id: Mapped[int] = mapped_column(
        ForeignKey("models.id"),
        nullable=False
    )

    connection_name: Mapped[str] = mapped_column(
        nullable=False
    )

    encrypted_api_key: Mapped[str] = mapped_column(
        nullable=False
    )

    enabled: Mapped[bool] = mapped_column(
        default=True,
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )



def create_user_connection(
        user_id,
        connection_name,
        provider,
        provider_model,
        api_key
):
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("Некорректный ID пользователя")

    if not isinstance(connection_name, str) or not connection_name.strip():
        raise ValueError("Некорректное название подключения")

    if not isinstance(provider, str) or provider.strip().lower() not in ("openrouter", "gigachat"):
        raise ValueError("Неподдерживаемый провайдер")

    if not isinstance(provider_model, str) or not provider_model.strip():
        raise ValueError("Некорректное название модели")

    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("Некорректный API-ключ")

    provider = provider.strip().lower()
    provider_model = provider_model.strip()
    connection_name = connection_name.strip()

    encrypted_api_key = _get_fernet().encrypt(api_key.strip().encode()).decode()

    with SessionLocal() as session:
        if session.get(User, user_id) is None:
            raise ValueError("Пользователь не найден")

        statement = select(Model).where(
            Model.name == provider_model,
            Model.provider == provider
        )

        model = session.scalars(statement).first()

        try:
            if model is None:
                model = Model(
                    name=provider_model,
                    provider=provider,
                    enabled=True
                )

                session.add(model)
                session.flush()

            connection = UserModelConnection(
                user_id=user_id,
                model_id=model.id,
                connection_name=connection_name,
                encrypted_api_key=encrypted_api_key,
                enabled=True
            )

            session.add(connection)
            session.flush()

            connection_id = connection.id

            session.commit()

        except IntegrityError as error:
            session.rollback()
            raise ValueError(
                "Не удалось создать подключение"
            ) from error

        return connection_id


def get_user_connections(user_id):
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("Некорректный ID пользователя")

    with SessionLocal() as session:
        statement = (
            select(
                UserModelConnection.id.label("connection_id"),
                UserModelConnection.connection_name,
                UserModelConnection.model_id,
                Model.provider,
                Model.name.label("provider_model"),
                UserModelConnection.enabled,
                Model.enabled.label("model_enabled")
            )
            .select_from(UserModelConnection)
            .join(
                Model,
                UserModelConnection.model_id == Model.id
            )
            .where(UserModelConnection.user_id == user_id)
        )

        result = session.execute(statement).mappings().all()

        return [dict(row) for row in result]

def update_user_connection(
        user_id,
        connection_id,
        connection_name=None,
        api_key=None,
        enabled=None
):
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("Некорректный ID пользователя")

    if type(connection_id) is not int or connection_id <= 0:
        raise ValueError("Некорректный ID подключения")

    if connection_name is not None:
        if not isinstance(connection_name, str) or not connection_name.strip():
            raise ValueError("Некорректное название подключения")

    if api_key is not None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("Некорректный API-ключ")

    if enabled is not None and not isinstance(enabled, bool):
        raise ValueError("Некорректное значение enabled")

    with SessionLocal() as session:
        statement = select(UserModelConnection).where(
            UserModelConnection.id == connection_id,
            UserModelConnection.user_id == user_id
        )

        connection = session.scalars(statement).first()

        if connection is None:
            return False

        if connection_name is not None:
            connection.connection_name = connection_name.strip()

        if api_key is not None:
            connection.encrypted_api_key = _get_fernet().encrypt(
                api_key.strip().encode()
            ).decode()

        if enabled is not None:
            connection.enabled = enabled

        try:
            session.commit()

        except IntegrityError as error:
            session.rollback()
            raise ValueError(
                "Не удалось изменить подключение"
            ) from error

        return True

def get_connection_for_llm(user_id, connection_id):
    if not isinstance(user_id, str) or not user_id.strip():
        return None

    if type(connection_id) is not int or connection_id <= 0:
        return None

    with SessionLocal() as session:
        statement = (
            select(
                UserModelConnection.id.label("connection_id"),
                UserModelConnection.user_id,
                UserModelConnection.model_id,
                UserModelConnection.connection_name,
                UserModelConnection.encrypted_api_key,
                Model.provider,
                Model.name.label("provider_model")
            )
            .select_from(UserModelConnection)
            .join(
                Model,
                UserModelConnection.model_id == Model.id
            )
            .where(
                UserModelConnection.id == connection_id,
                UserModelConnection.user_id == user_id,
                UserModelConnection.enabled.is_(True),
                Model.enabled.is_(True)
            )
        )

        connection = session.execute(statement).mappings().first()

        if connection is None:
            return None

        api_key = _get_fernet().decrypt(
            connection["encrypted_api_key"].encode()
        ).decode()

        return {
            "connection_id": connection["connection_id"],
            "user_id": connection["user_id"],
            "model_id": connection["model_id"],
            "connection_name": connection["connection_name"],
            "provider": connection["provider"],
            "provider_model": connection["provider_model"],
            "api_key": api_key
        }


# ==============================ТАБЛИЦА МОДЕЛЕЙ===========================================



class Model(Base):
    __tablename__ = "models"
    __table_args__ = (
        UniqueConstraint("name", "provider", name="uq_model_name_provider"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(nullable=False)
    provider: Mapped[str] = mapped_column(nullable=False)
    enabled: Mapped[bool] = mapped_column(default=True)

def create_model(name, provider, enabled=True):
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Некорректное имя модели")
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("Некорректное имя провайдера")
    if not isinstance(enabled, bool):
        raise ValueError("enabled должен быть логическим значением")
    with SessionLocal() as session:
        statement = select(Model).where(Model.name == name,Model.provider == provider )
        result = session.scalars(statement)
        existing_model = result.first()
        if existing_model is None:
            model = Model(name=name, provider=provider, enabled=enabled )
            try:
                session.add(model)
                session.commit()
            except IntegrityError as error:
                session.rollback()
                statement = select(Model).where(Model.name == name,Model.provider == provider)
                result = session.scalars(statement)
                existing_model = result.first()
                if existing_model is not None:
                    return False
                raise ValueError("Нарушение целостности базы данных") from error
            return True
        else:
            return False

def get_models(model_id=None, name=None, provider=None, enabled=True):
    with SessionLocal() as session:
        statement = select(Model)
        if model_id is not None:
            statement = statement.where(Model.id == model_id)
        if name is not None:
            statement = statement.where(Model.name == name)
        if provider is not None:
            statement = statement.where(Model.provider == provider)
        if enabled is not None:
            statement = statement.where(Model.enabled == enabled)
        result = session.scalars(statement)
        return result.all()



def update_model_status(model_id, enabled):
    if type(model_id) is not int or model_id <= 0:
        raise ValueError("Некорректный id модели")
    if not isinstance(enabled, bool):
        raise ValueError("Enabled должен быть логическим значением")
    with SessionLocal() as session:
        model = session.get(Model, model_id)
        if model is not None:
            try:
                model.enabled = enabled
                session.commit()
            except IntegrityError as error:
                session.rollback()
                raise ValueError("Нарушение целостности базы данных") from error
            return True
        else:
            return False


# =================================ТАБЛИЦА ЗАПРОСОВ=======================================


class Request(Base):
    __tablename__ = "requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[str] = mapped_column( ForeignKey("users.id"), nullable=False, index=True)
    model_id: Mapped[int] = mapped_column(ForeignKey ( "models.id"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(nullable=False)
    latency_ms: Mapped[float] = mapped_column()
    security_ms: Mapped[float] = mapped_column()
    llm_ms: Mapped[float | None] = mapped_column(nullable=True)
    has_file: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
    nullable=False, default=lambda: datetime.now(timezone.utc), index=True)

def save_request(user_id, model_id, status, latency_ms, security_ms, llm_ms=None, has_file=False):
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("Некорректный id пользователя")
    if type(model_id) is not int or model_id <= 0:
        raise ValueError("Некорректный id модели")
    if not isinstance(status, str) or status not in VALID_REQUEST_STATUSES:
        raise ValueError("Некорректный статус запроса")
    _validate_latency(latency_ms, "latency_ms")
    _validate_latency(security_ms, "security_ms")
    if llm_ms is not None:
        _validate_latency(llm_ms, "llm_ms")
    if not isinstance(has_file, bool):
        raise ValueError("has_file должен быть логическим значением")
    with SessionLocal() as session:
        request = Request(user_id=user_id, model_id=model_id,status=status , latency_ms=latency_ms, security_ms=security_ms, llm_ms=llm_ms, has_file=has_file)
        try:
            session.add(request)
            session.commit()
        except IntegrityError as error:
            session.rollback()
            raise ValueError("Не удалось провести сохранение. Нарушение целостности базы данных") from error
        return request.id

def get_requests(user_id = None, model_id = None, status=None, has_file=None):
    with SessionLocal() as session:
        statement = select(Request)
        if user_id is not None:
            statement = statement.where(Request.user_id == user_id )
        if model_id is not None:
            statement = statement.where(Request.model_id == model_id )
        if status is not None:
            statement = statement.where(Request.status == status)
        if has_file is not None:
            statement = statement.where(Request.has_file == has_file)
        statement = statement.order_by(Request.created_at.desc())
        result = session.scalars(statement)
        return result.all()



# ==============================ТАБЛИЦА ПРАВИЛ ЗАЩИТЫ=====================================



class SecurityRule(Base):
    __tablename__ = "security_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(nullable=False, unique=True)
    description: Mapped[str] = mapped_column()
    enabled: Mapped[bool] = mapped_column(default=True)
    parameters: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
    nullable=False,
    default=lambda: datetime.now(timezone.utc),
    onupdate=lambda: datetime.now(timezone.utc))

def create_security_rule(name, description, enabled=True, parameters=None):
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Некорректное имя правила")
    if not isinstance(description, str):
        raise ValueError("Описание правила должно быть строкой")
    if not isinstance(enabled, bool):
        raise ValueError("enabled должен быть логическим значением")
    if parameters is not None:
        _validate_parameters(parameters)
    with SessionLocal() as session:
        if parameters is None:
            parameters = {}
        statement = select(SecurityRule).where(SecurityRule.name == name)
        result = session.scalars(statement)
        existing_rule = result.first()
        if existing_rule is None:
            rule = SecurityRule(name=name, description=description, enabled=enabled, parameters=parameters )
            try:
                session.add(rule)
                session.commit()
            except IntegrityError as error:
                session.rollback()
                statement = select(SecurityRule).where(SecurityRule.name == name)
                result = session.scalars(statement)
                existing_rule = result.first()
                if existing_rule is None:
                    raise ValueError("Нарушение целостности базы данных.") from error
                else:
                    return False
            return True
        else:
            return False

def get_security_rule(rule_id=None, name=None, description=None, enabled=True, parameters=None):
    with SessionLocal() as session:
        statement = select(SecurityRule)
        if rule_id is not None:
            statement = statement.where(SecurityRule.id == rule_id)
        if name is not None:
            statement = statement.where(SecurityRule.name == name)
        if description is not None:
            statement = statement.where(SecurityRule.description == description)
        if enabled is not None:
            statement = statement.where(SecurityRule.enabled == enabled)
        if parameters is not None:
            statement = statement.where(SecurityRule.parameters == parameters)
        result = session.scalars(statement)
        return result.all()


def update_security_rule(rule_id, description=None, enabled=None, parameters=None):
    if type(rule_id) is not int or rule_id <= 0:
        raise ValueError("Некорректный id правила")
    if description is not None and not isinstance(description, str):
        raise ValueError("Описание правила должно быть строкой")
    if enabled is not None and not isinstance(enabled, bool):
        raise ValueError("enabled должен быть логическим значением")
    if parameters is not None:
        _validate_parameters(parameters)
    with SessionLocal() as session:
        rule = session.get(SecurityRule, rule_id)
        if rule is None:
            return False
        try:
            if description is not None:
                rule.description = description
            if enabled is not None:
                rule.enabled = enabled
            if parameters is not None:
                rule.parameters = parameters
            session.commit()
        except IntegrityError as error:
            session.rollback()
            raise ValueError ("Нарушение целостности базы данных") from error
        return True


# ==============================ТАБЛИЦА СОБЫТИЙ БЕЗОПАСНОСТИ==========================


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("requests.id"), nullable=False, index=True)
    rule_id: Mapped[int | None] = mapped_column(ForeignKey("security_rules.id"), index=True)
    event_type: Mapped[str] = mapped_column(nullable=False)
    action: Mapped[str] = mapped_column()
    stage: Mapped[str] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
    default= lambda: datetime.now(timezone.utc), index=True)


def save_security_event(request_id, event_type, action, stage,rule_id=None ):
    if type(request_id) is not int or request_id <= 0:
        raise ValueError("Некорректный id запроса")
    if rule_id is not None and (type(rule_id) is not int or rule_id <= 0):
        raise ValueError("Некорректный id правила")
    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("Некорректный тип события")
    if not isinstance(action, str) or action not in VALID_SECURITY_EVENT_ACTIONS:
        raise ValueError("Некорректное действие")
    if not isinstance(stage, str) or stage not in VALID_SECURITY_EVENT_STAGES:
        raise ValueError("Некорректный этап проверки")
    with SessionLocal() as session:
        security_event=SecurityEvent(request_id=request_id, event_type=event_type, action=action, stage=stage, rule_id=rule_id)
        try:
            session.add(security_event)
            session.commit()
            return security_event.id
        except IntegrityError as error:
            session.rollback()
            raise ValueError("Не удалось сохранить событие безопасности. Нарушение целостности базы данных") from error

def get_security_events(request_id=None, event_type=None, action=None, stage=None, rule_id=None, user_id=None):
    with SessionLocal() as session:
        statement = select(SecurityEvent)
        if user_id is not None:
            statement = statement.join(
                Request,
                SecurityEvent.request_id == Request.id
            ).where(Request.user_id == user_id)
        if request_id is not None:
            statement = statement.where(SecurityEvent.request_id == request_id)
        if event_type is not None:
            statement = statement.where(SecurityEvent.event_type == event_type)
        if action is not None:
            statement = statement.where(SecurityEvent.action == action)
        if stage is not None:
            statement = statement.where(SecurityEvent.stage == stage)
        if rule_id is not None:
            statement = statement.where(SecurityEvent.rule_id == rule_id)
        statement = statement.order_by(SecurityEvent.created_at.desc())
        result=session.scalars(statement)
        return result.all()



# =============================ТАБЛИЦА НАСТРОЕК МАСКИРОВАНИЯ========================



class MaskingSetting(Base):
    __tablename__ = "masking_settings"
    __table_args__ = (
        UniqueConstraint(
            "category", "country",
            name="uq_masking_category_country"
        ),
        Index(
            "uq_masking_category_without_country",
            "category",
            unique=True,
            sqlite_where=text("country IS NULL")
        ),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    category:Mapped[str] = mapped_column(nullable=False)
    enabled:Mapped[bool] = mapped_column(default=True)
    method:Mapped[str] = mapped_column(default="replace")
    country: Mapped[str | None] = mapped_column(nullable=True, default=None)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )


def create_masking_setting(category, enabled=True, method="replace", country=None):
    if not isinstance(category, str) or not category.strip():
        raise ValueError("Некорректная категория маскирования")
    if not isinstance(enabled, bool):
        raise ValueError("enabled должен быть логическим значением")
    if not isinstance(method, str) or not method.strip():
        raise ValueError("Некорректный метод маскирования")
    if country is not None and (not isinstance(country, str) or not country.strip()):
        raise ValueError("Некорректная страна")
    with SessionLocal() as session:
        statement = select(MaskingSetting).where(MaskingSetting.category == category, MaskingSetting.country == country)
        result = session.scalars(statement)
        existing_setting = result.first()
        if existing_setting is None:
            masking_setting = MaskingSetting(category=category, enabled=enabled, method=method, country=country)
            try:
                session.add(masking_setting)
                session.commit()
            except IntegrityError as error:
                session.rollback()
                statement = select(MaskingSetting).where(MaskingSetting.category == category, MaskingSetting.country == country)
                result = session.scalars(statement)
                existing_setting = result.first()
                if existing_setting is None:
                    raise ValueError("Нарушение целостности базы данных") from error
                else:
                    return False
            return True
        return False


def get_masking_settings(setting_id=None, category=None,
                         enabled=None, method=None, country=None):
    with SessionLocal() as session:
        statement = select(MaskingSetting)

        if setting_id is not None:
            statement = statement.where(MaskingSetting.id == setting_id)
        if category is not None:
            statement = statement.where(MaskingSetting.category == category)
        if enabled is not None:
            statement = statement.where(MaskingSetting.enabled == enabled)
        if method is not None:
            statement = statement.where(MaskingSetting.method == method)
        if country is not None:
            statement = statement.where(MaskingSetting.country == country)
        result = session.scalars(statement)
        return result.all()


def update_masking_setting(setting_id, enabled=None, method=None):
    if type(setting_id) is not int or setting_id <= 0:
        raise ValueError("Некорректный id настройки маскирования")
    if enabled is not None and not isinstance(enabled, bool):
        raise ValueError("enabled должен быть логическим значением")
    if method is not None and (not isinstance(method, str) or not method.strip()):
        raise ValueError("Некорректный метод маскирования")
    with SessionLocal() as session:
        masking_setting = session.get(MaskingSetting, setting_id)
        try:
            if masking_setting is None:
                return False
            if enabled is not None:
                masking_setting.enabled = enabled
            if method is not None:
                masking_setting.method = method
            session.commit()
        except IntegrityError as error:
            session.rollback()
            raise ValueError("Нарушение целостности базы данных") from error
        return True

def update_masking_category(category, enabled):
    if not isinstance(category, str) or not category.strip():
        raise ValueError("Некорректная категория маскирования")

    if not isinstance(enabled, bool):
        raise ValueError("enabled должен быть логическим значением")

    with SessionLocal() as session:
        statement = select(MaskingSetting).where(
            MaskingSetting.category == category
        )

        settings = session.scalars(statement).all()

        if not settings:
            return False

        try:
            for setting in settings:
                setting.enabled = enabled

            session.commit()

        except IntegrityError as error:
            session.rollback()

            raise ValueError(
                "Нарушение целостности базы данных"
            ) from error

        return True

def init_db():
    Base.metadata.create_all(bind=engine)



if __name__ == "__main__":
    init_db()

#    /\_/\
#   ( -.- )  zZz
#    > ^ <
#
#  база данных готова.
#  котик отдыхает.