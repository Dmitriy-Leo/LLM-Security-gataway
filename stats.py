
from sqlalchemy import select, func
from database import SessionLocal, User, Model, Request, SecurityEvent, SecurityRule
from database import (
    VALID_REQUEST_STATUSES,
    VALID_SECURITY_EVENT_ACTIONS,
    VALID_SECURITY_EVENT_STAGES
)
def _validate_filters(
    user_id=None,
    model_id=None,
    status=None,
    has_file=None,
    request_id=None,
    rule_id=None,
    event_type=None,
    action=None,
    stage=None
):
    if request_id is not None:
        if type(request_id) is not int or request_id<=0:
            raise ValueError("Некорректный id запроса")
    if rule_id is not None:
        if type(rule_id) is not int or rule_id<=0:
            raise ValueError("Некорректный id правила")
    if event_type is not None:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("Некорректное значение")
    if action is not None:
        if not isinstance(action, str) or action not in VALID_SECURITY_EVENT_ACTIONS:
            raise ValueError("Некорректное значение")
    if stage is not None:
        if  not isinstance(stage, str) or stage not in VALID_SECURITY_EVENT_STAGES:
            raise ValueError("Некорректное значение")
    if user_id is not None:
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("Некорректный id пользователя")
    if model_id is not None:
        if type(model_id) is not int or model_id <= 0:
            raise ValueError("Некорректный id модели")
    if status is not None:
        if not isinstance(status, str) or status not in VALID_REQUEST_STATUSES:
            raise ValueError("Некорректный статус запроса")
    if has_file is not None:
        if not isinstance(has_file, bool):
            raise ValueError("Некорректное значение")

def get_request_count(user_id=None,model_id=None, status=None, has_file=None  ):
    _validate_filters(user_id=user_id, model_id=model_id, status=status, has_file=has_file)
    with SessionLocal() as session:
        statement = select(func.count(Request.id))
        if user_id is not None:
            statement = statement.where(Request.user_id == user_id)
        if model_id is not None:
            statement = statement.where(Request.model_id == model_id)
        if status is not None:
            statement = statement.where(Request.status == status)
        if has_file is not None:
            statement = statement.where(Request.has_file == has_file)
        result = session.scalar(statement)
        return result

def get_average_latency(user_id=None, model_id=None, status=None, has_file=None):
    _validate_filters(user_id=user_id, model_id=model_id, status=status, has_file=has_file)
    with SessionLocal() as session:
        statement = select(func.avg(Request.latency_ms))
        if user_id is not None:
            statement = statement.where(Request.user_id == user_id)
        if model_id is not None:
            statement = statement.where(Request.model_id == model_id)
        if status is not None:
            statement = statement.where(Request.status == status)
        if has_file is not None:
            statement = statement.where(Request.has_file == has_file)
        result = session.scalar(statement)
        return result

def get_security_event_count(request_id=None,rule_id=None,
    event_type=None,action=None,stage=None, user_id=None, model_id=None):
    _validate_filters(request_id=request_id, rule_id=rule_id, event_type=event_type, action=action, stage=stage, user_id=user_id, model_id=model_id)
    with SessionLocal() as session:
        statement = select(func.count(SecurityEvent.id))
        if request_id is not None:
            statement = statement.where(SecurityEvent.request_id == request_id)
        if rule_id is not None:
            statement = statement.where(SecurityEvent.rule_id == rule_id)
        if event_type is not None:
            statement = statement.where(SecurityEvent.event_type == event_type)
        if action is not None:
            statement = statement.where(SecurityEvent.action == action)
        if stage is not None:
            statement = statement.where(SecurityEvent.stage == stage)
        if user_id is not None or model_id is not None:
            statement = statement.join(Request, SecurityEvent.request_id == Request.id)
            if user_id is not None:
                statement = statement.where(Request.user_id == user_id)
            if model_id is not None:
                statement = statement.where(Request.model_id == model_id)
        result = session.scalar(statement)
        return result

def get_model_distribution(user_id=None, status=None):
    _validate_filters(user_id=user_id, status=status)
    with (SessionLocal() as session):
        statement = select(
            Model.id,
            Model.name,
            Model.provider,
            func.count(Request.id).label("request_count")
        ).select_from(Model
        ).join(Request, Model.id == Request.model_id)
        if user_id is not None:
            statement=statement.where(Request.user_id == user_id)
        if status is not None:
            statement=statement.where(Request.status == status)
        statement = statement.group_by(Model.id, Model.name, Model.provider)
        result = session.execute(statement)
        return result.all()

def get_request_by_date(user_id=None, model_id=None, status=None):
    _validate_filters(user_id=user_id, model_id=model_id, status=status)
    with SessionLocal() as session:
        statement = select(
            func.date(Request.created_at).label("date"),
            func.count(Request.id).label("request_count")
        )
        if user_id is not None:
            statement = statement.where(Request.user_id == user_id)
        if model_id is not None:
            statement = statement.where(Request.model_id == model_id)
        if status is not None:
            statement = statement.where(Request.status == status)
        statement = statement.group_by(func.date(Request.created_at)
        ).order_by(func.date(Request.created_at).asc())
        result = session.execute(statement)
        return result.all()

def get_stats_by_user(user_id):
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("Некорректный id пользователя")
    total_requests = get_request_count(user_id=user_id)
    allowed_requests = get_request_count(user_id=user_id, status='allowed')
    blocked_requests = get_request_count(user_id=user_id, status='blocked')
    error_requests = get_request_count(user_id=user_id, status='error')
    security_events = get_security_event_count(user_id=user_id)
    masked_events = get_security_event_count(user_id=user_id, action='masked')
    average_latency_ms=get_average_latency(user_id=user_id)
    if total_requests > 0:
        blocked_percentage=blocked_requests/total_requests*100
    else:
        blocked_percentage=0
    return {
        "user_id": user_id,
        "total_requests": total_requests,
        "allowed_requests": allowed_requests,
        "blocked_requests": blocked_requests,
        "error_requests": error_requests,
        "security_events": security_events,
        "masked_events": masked_events,
        "average_latency_ms": average_latency_ms,
        "blocked_percentage": blocked_percentage
    }

def get_system_stats():
    total_requests = get_request_count()
    allowed_requests = get_request_count(status='allowed')
    blocked_requests = get_request_count(status='blocked')
    error_requests = get_request_count(status='error')
    security_events = get_security_event_count()
    masked_events = get_security_event_count(action='masked')
    average_latency_ms=get_average_latency()
    if total_requests > 0:
        blocked_percentage = blocked_requests/total_requests*100
    else:
        blocked_percentage=0
    with SessionLocal() as session:
        total_users = session.scalar(select(func.count(User.id)))
        total_models = session.scalar(select(func.count(Model.id)))
        enabled_models = session.scalar(select(func.count(Model.id)
        ).where(Model.enabled == True))
        enabled_rules= session.scalar(select(func.count(SecurityRule.id)
        ).where(SecurityRule.enabled == True))
    return {
            "total_requests": total_requests,
            "allowed_requests": allowed_requests,
            "blocked_requests": blocked_requests,
            "error_requests": error_requests,
            "security_events": security_events,
            "masked_events": masked_events,
            "average_latency_ms": average_latency_ms,
            "blocked_percentage": blocked_percentage,
            "total_users": total_users,
            "total_models": total_models,
            "enabled_models": enabled_models,
            "enabled_rules": enabled_rules
        }