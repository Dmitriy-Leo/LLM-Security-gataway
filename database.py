from xmlrpc.client import DateTime

from sqlalchemy import create_engine, String, DateTime, select, ForeignKey, event, JSON
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Mapped, mapped_column
from datetime import datetime, timezone


DATABASE_URL = "sqlite:///gateway.db"

engine = create_engine(DATABASE_URL)

@event.listens_for(engine, "connect")
def enable_foreign_keys(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

SessionLocal = sessionmaker(bind=engine)

class Base(DeclarativeBase):
    pass



# ==============================ТАБЛИЦА ПОЛЬЗОВАТЕЛЕЙ=====================================


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(nullable=False)
    role: Mapped[str] = mapped_column(nullable=False, default="user")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))

def create_user(user_id, username, role="user"):
    with SessionLocal() as session:
        existing_user = session.get(User, user_id)
        if existing_user is not None:
            return False
        else:
            user = User(id=user_id, username=username, role=role)
            session.add(user)
            session.commit()
            return True
def get_user(user_id):
    with SessionLocal() as session:
        return session.get(User, user_id)



# ==============================ТАБЛИЦА МОДЕЛЕЙ===========================================



class Model(Base):
    __tablename__ = "models"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(nullable=False)
    provider: Mapped[str] = mapped_column(nullable=False)
    enabled: Mapped[bool] = mapped_column(default=True)

def create_model(name, provider, enabled=True):
    with SessionLocal() as session:
        statement = select(Model).where(Model.name == name,Model.provider == provider )
        result = session.scalars(statement)
        existing_model = result.first()
        if existing_model is None:
            model = Model(name=name, provider=provider, enabled=enabled )
            session.add(model)
            session.commit()
            return True
        else:
            return False

def get_model(model_id):
    with SessionLocal() as session:
        return session.get(Model, model_id)

def get_all_models():
    with SessionLocal() as session:
        statement = select(Model)
        result = session.scalars(statement)
        return result.all()

def get_enabled_models():
    with SessionLocal() as session:
        statement = select(Model).where(Model.enabled == True)
        result = session.scalars(statement)
        return result.all()

def update_model_status(model_id, enabled):
    with SessionLocal() as session:
        model = session.get(Model, model_id)
        if model is not None:
            model.enabled = enabled
            session.commit()
            return True
        else:
            return False


# =================================ТАБЛИЦА ЗАПРОСОВ=======================================


class Request(Base):
    __tablename__ = "requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[str] = mapped_column( ForeignKey("users.id"), nullable=False)
    model_id: Mapped[int] = mapped_column(ForeignKey ( "models.id"), nullable=False)
    status: Mapped[str] = mapped_column(nullable=False)
    latency_ms: Mapped[float] = mapped_column()
    security_ms: Mapped[float] = mapped_column()
    llm_ms: Mapped[float | None] = mapped_column(nullable=True)
    has_file: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))

def save_request(user_id, model_id, status, latency_ms, security_ms, llm_ms=None, has_file=False):
    with SessionLocal() as session:
        request = Request(user_id=user_id, model_id=model_id,status=status , latency_ms=latency_ms, security_ms=security_ms, llm_ms=llm_ms, has_file=has_file)
        session.add(request)
        session.commit()
        return request.id

def get_requests(user_id = None, model_id = None, status=None):
    with SessionLocal() as session:
        statement = select(Request)
        if user_id is not None:
            statement = statement.where(Request.user_id == user_id )
        if model_id is not None:
            statement = statement.where(Request.model_id == model_id )
        if status is not None:
            statement = statement.where(Request.status == status)
        statement = statement.order_by(Request.created_at.desc())
        result = session.scalars(statement)
        return result.all()



# ==============================ТАБЛИЦА ПРАВИЛ ЗАЩИТЫ=====================================

class SecurityRule(Base):
    __tablename__ = "security_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(nullable=False, unique=True)
    description: Mapped[str] = mapped_column(nullable=False)
    enabled: Mapped[bool] = mapped_column(default=True)
    parameters: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
    nullable=False,
    default=lambda: datetime.now(timezone.utc),
    onupdate=lambda: datetime.now(timezone.utc))




def init_db():
    Base.metadata.create_all(bind=engine)



if __name__ == "__main__":
    init_db()

    user = get_user("1")


