
from sqlalchemy import create_engine, DateTime, select, ForeignKey, event, JSON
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
    description: Mapped[str] = mapped_column()
    enabled: Mapped[bool] = mapped_column(default=True)
    parameters: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
    nullable=False,
    default=lambda: datetime.now(timezone.utc),
    onupdate=lambda: datetime.now(timezone.utc))

def create_security_rule(name, description, enabled=True, parameters=None):
    with SessionLocal() as session:
        if parameters is None:
            parameters = {}
        statement = select(SecurityRule).where(SecurityRule.name == name)
        result = session.scalars(statement)
        existing_rule = result.first()
        if existing_rule is None:
            rule = SecurityRule(name=name, description=description, enabled=enabled, parameters=parameters )
            session.add(rule)
            session.commit()
            return True
        else:
            return False

def get_security_rule(rule_id):
    with SessionLocal() as session:
        return session.get(SecurityRule, rule_id)

def get_all_security_rules():
    with SessionLocal() as session:
        statement = select(SecurityRule)
        result = session.scalars(statement)
        return result.all()

def get_enabled_security_rules():
    with SessionLocal() as session:
        statement = select(SecurityRule).where(SecurityRule.enabled == True)
        result = session.scalars(statement)
        return result.all()

def update_security_rule(rule_id, description=None, enabled=None, parameters=None):
    with SessionLocal() as session:
        rule = session.get(SecurityRule, rule_id)
        if rule is None:
            return False
        if description is not None:
            rule.description = description
        if enabled is not None:
            rule.enabled = enabled
        if parameters is not None:
            rule.parameters = parameters
        session.commit()
        return True


# ==============================ТАБЛИЦА СОБЫТИЙ БЕЗОПАСНОСТИ==========================


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("requests.id"), nullable=False)
    rule_id: Mapped[int | None] = mapped_column(ForeignKey("security_rules.id"))
    event_type: Mapped[str] = mapped_column(nullable=False)
    action: Mapped[str] = mapped_column()
    stage: Mapped[str] = mapped_column()
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default= lambda: datetime.now(timezone.utc))


def save_security_event(request_id, event_type, action, stage,rule_id=None ):
    with SessionLocal() as session:
        security_event=SecurityEvent(request_id=request_id, event_type=event_type, action=action, stage=stage, rule_id=rule_id)
        session.add(security_event)
        session.commit()
        return security_event.id

def get_security_events(request_id=None, event_type=None, action=None, stage=None, rule_id=None):
    with SessionLocal() as session:
        statement = select(SecurityEvent)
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
    id: Mapped[int] = mapped_column(primary_key=True)
    category:Mapped[str] = mapped_column(nullable=False, unique=True)
    enabled:Mapped[bool] = mapped_column(default=True)
    method:Mapped[str] = mapped_column(default="replace")
    updated_at:Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda:datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

def create_masking_setting(category, enabled=True, method="replace"):
    with SessionLocal() as session:
        statement = select(MaskingSetting).where(MaskingSetting.category == category)
        result = session.scalars(statement)
        existing_setting = result.first()
        if existing_setting is None:
            masking_setting = MaskingSetting(category=category, enabled=enabled, method=method)
            session.add(masking_setting)
            session.commit()
            return True
        return False

def get_all_masking_settings():
    with SessionLocal() as session:
        statement = select(MaskingSetting)
        result = session.scalars(statement)
        return result.all()

def get_enabled_masking_settings():
    with SessionLocal() as session:
        statement = select(MaskingSetting).where(MaskingSetting.enabled == True)
        result = session.scalars(statement)
        return result.all()

def update_masking_setting(setting_id, enabled=None, method=None):
    with SessionLocal() as session:
        masking_setting = session.get(MaskingSetting, setting_id)
        if masking_setting is None:
            return False
        if enabled is not None:
            masking_setting.enabled = enabled
        if method is not None:
            masking_setting.method = method
        session.commit()
        return True

def init_db():
    Base.metadata.create_all(bind=engine)



if __name__ == "__main__":
    init_db()


