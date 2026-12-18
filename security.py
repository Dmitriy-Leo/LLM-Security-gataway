import re
from functools import lru_cache
from typing import Any,Iterable
# ============================================================
# ДОПУСТИМЫЕ ЗНАЧЕНИЯ
# ============================================================

ALLOWED_CATEGORIES = [
    "PASSWORD",
    "API_SECRET",
    "COMMERCIAL",
    "INTERNAL",
]

ALLOWED_SEVERITIES = [
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
]

ALLOWED_ACTIONS = [
    "ALLOW",
    "WARN",
    "BLOCK",
]

ALLOWED_DIRECTIONS = [
    "request",
    "response",
]

allowed_values = {
    "category": ALLOWED_CATEGORIES,
    "severity": ALLOWED_SEVERITIES,
    "action": ALLOWED_ACTIONS,
}
SUPPORTED_LANGUAGES = {"ru", "en", "be", "kk", "hy", "ky"}

# ============================================================
# ПРАВИЛА ПО УМОЛЧАНИЮ
# Используются, если правила из базы не были переданы.
# ============================================================

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        # id у правила по умолчанию не указываем:
        # такого правила может не быть в таблице security_rules,
        # и save_security_event() упадёт по внешнему ключу.
        "name": "Обнаружение пароля",
        # Ищем password/passwd/pwd и русские/другие распространённые подписи.
        "pattern": (
            r"(?i)(?<!\w)(?:password|passwd|pwd|пароль|құпиясөз|"
            r"сырсөз|құпия сөз)\s*[:=]\s*\S+"
        ),
        "category": "PASSWORD",
        "severity": "HIGH",
        "action": "BLOCK",
        "enabled": True,
    },
    {
        "name": "Обнаружение API-ключа",
        "pattern": (
            r"(?i)(?<!\w)(?:api[_-]?key|api[_-]?secret|"
            r"ключ[_ -]?api|api кілті)\s*[:=]\s*\S+"
        ),
        "category": "API_SECRET",
        "severity": "CRITICAL",
        "action": "BLOCK",
        "enabled": True,
    },
    {
        "name": "Обнаружение токена",
        "pattern": (
            r"(?i)(?<!\w)(?:token|access[_-]?token|refresh[_-]?token|"
            r"токен|қол жеткізу токені)\s*[:=]\s*\S+"
        ),
        "category": "API_SECRET",
        "severity": "CRITICAL",
        "action": "BLOCK",
        "enabled": True,
    },
    {
        "name": "Маркер внутренней информации",
        "pattern": r"(?i)(?<!\w)INTERNAL_ONLY(?!\w)",
        "category": "INTERNAL",
        "severity": "HIGH",
        "action": "WARN",
        "enabled": True,
    },
    {
        "name": "Маркер конфиденциальной информации",
        "pattern": r"(?i)(?<!\w)CONFIDENTIAL_ONLY(?!\w)",
        "category": "COMMERCIAL",
        "severity": "HIGH",
        "action": "BLOCK",
        "enabled": True,
    },
]


# ============================================================
# МАРКЕРЫ КОНФИДЕНЦИАЛЬНОЙ И КОММЕРЧЕСКОЙ ИНФОРМАЦИИ
# ============================================================

CONFIDENTIALITY_MARKERS = {
    "ru": [
        "коммерческая тайна",
        "конфиденциально",
        "не разглашать",
        "внутреннее использование",
        "не передавать третьим лицам",
        "секретная информация",
    ],
    "en": [
        "trade secret",
        "confidential",
        "do not disclose",
        "internal use only",
        "not for third parties",
        "proprietary information",
    ],
    "be": [
        "камерцыйная таямніца",
        "канфідэнцыйна",
        "не разгалошваць",
        "для ўнутранага выкарыстання",
    ],
    "kk": [
        "коммерциялық құпия",
        "құпия ақпарат",
        "жария етпеу",
        "ішкі пайдалану үшін",
    ],
    "hy": [
        "առևտրային գաղտնիք",
        "գաղտնի տեղեկություն",
        "չհրապարակել",
    ],
    "ky": [
        "коммерциялык сыр",
        "купуя маалымат",
        "жарыя кылбоо",
    ],
}

COMMERCIAL_CONTENT_MARKERS = {
    "ru": [
        "рецептура",
        "состав продукта",
        "технологический процесс",
        "производственная технология",
        "формула продукта",
        "себестоимость",
        "закрытые цены",
    ],
    "en": [
        "recipe",
        "product formula",
        "manufacturing process",
        "production technology",
        "product composition",
        "production cost",
        "confidential pricing",
    ],
    "be": [
        "рэцэптура",
        "склад прадукту",
        "тэхналагічны працэс",
        "сабекошт",
    ],
    "kk": [
        "өнім құрамы",
        "өндіріс технологиясы",
        "өнім формуласы",
        "өзіндік құны",
    ],
    "hy": [
        "արտադրանքի բաղադրություն",
        "արտադրական տեխնոլոգիա",
        "արտադրանքի բանաձև",
    ],

    "ky": [
        "продукциянын курамы",
        "өндүрүш технологиясы",
        "продукциянын формуласы",
    ],
}


# ============================================================
# ПРОВЕРКА И ПРЕОБРАЗОВАНИЕ ПРАВИЛ ИЗ БАЗЫ
# ============================================================

def convert_db_rule(db_rule):
    """
    Преобразует объект SecurityRule из базы данных
    в обычный словарь, который понимает security.py.

    В вашей базе:
    - name находится в отдельном поле;
    - enabled находится в отдельном поле;
    - pattern, category, severity и action находятся
      внутри словаря parameters.
    """

    parameters = db_rule.parameters

    if not isinstance(parameters, dict):
        raise ValueError("parameters правила должен быть словарём")

    required_fields = [
        "pattern",
        "category",
        "severity",
        "action",
    ]

    for field in required_fields:
        if field not in parameters:
            raise ValueError(
                f"В правиле из базы отсутствует поле: {field}"
            )

    rule = {
        "id": db_rule.id,
        "name": db_rule.name,
        "pattern": parameters["pattern"],
        "category": parameters["category"],
        "severity": parameters["severity"],
        "action": parameters["action"],
        "enabled": db_rule.enabled,
    }

    if not validate_rule(rule):
        raise ValueError(
            f"Правило с id={db_rule.id} содержит некорректные данные"
        )

    return rule


def validate_rule(rule):
    """
    Проверяет структуру правила перед использованием.
    Некорректное регулярное выражение не допускается.
    """

    if not isinstance(rule, dict):
        return False

    if "id" in rule:
        if type(rule["id"]) is not int or rule["id"] <= 0:
            return False

    required_fields = [
        "name",
        "pattern",
        "category",
        "severity",
        "action",
        "enabled",
    ]

    for field in required_fields:
        if field not in rule:
            return False

    if not isinstance(rule["enabled"], bool):
        return False

    string_fields = [
        "name",
        "pattern",
        "category",
        "severity",
        "action",
    ]

    for field in string_fields:
        if not isinstance(rule[field], str) or not rule[field].strip():
            return False

    for field, allowed_list in allowed_values.items():
        if rule[field] not in allowed_list:
            return False

    try:
        re.compile(rule["pattern"])
    except (re.error, TypeError):
        return False

    return True


@lru_cache(maxsize=512)
def _compile_pattern(pattern: str) -> re.Pattern[str]:
    """Компилирует выражение один раз и повторно использует готовый объект."""
    return re.compile(pattern)

def _normalise_languages(
    enabled_languages: Iterable[str] | None,
) -> set[str]:
    """
    Проверяет выбранные языки.

    None означает «использовать все поддерживаемые языки».
    Пустой набор означает «не проверять контекст ни на одном языке».
    """
    if enabled_languages is None:
        return set(SUPPORTED_LANGUAGES)

    languages = set(enabled_languages)

    # Неизвестный код языка — ошибка конфигурации, а не повод молча его игнорировать.
    unknown = languages - SUPPORTED_LANGUAGES
    if unknown:
        raise ValueError(f"Неподдерживаемые языки: {sorted(unknown)}")

    return languages

# ============================================================
# ПРОВЕРКА КОММЕРЧЕСКОГО КОНТЕКСТА
# ============================================================

def check_commercial_context(text):
    """
    Проверяет, встречаются ли в одном тексте:
    1. Маркеры конфиденциальности.
    2. Маркеры коммерческой информации.

    Если найдены оба типа маркеров одного языка,
    возвращается BLOCK.

    Если найден только один тип маркеров,
    возвращается WARN.
    """

    if not isinstance(text, str):
        return {
            "decision": "BLOCK",
            "category": "COMMERCIAL",
            "reason": "Invalid input type",
        }

    text_lower = text.lower()

    for language in CONFIDENTIALITY_MARKERS:

        confidentiality_found = any(
            marker in text_lower
            for marker in CONFIDENTIALITY_MARKERS[language]
        )

        commercial_found = any(
            marker in text_lower
            for marker in COMMERCIAL_CONTENT_MARKERS[language]
        )
        if confidentiality_found and commercial_found:
            return {
                "decision": "BLOCK",
                "category": "COMMERCIAL",
                "reason": "Confidential commercial information detected",
            }
    for language in CONFIDENTIALITY_MARKERS:
        confidentiality_found = any(
            marker in text_lower
            for marker in CONFIDENTIALITY_MARKERS[language]
        )
        commercial_found = any(
            marker in text_lower
            for marker in COMMERCIAL_CONTENT_MARKERS[language]
        )

        if confidentiality_found or commercial_found:
            return {
                "decision": "WARN",
                "category": "COMMERCIAL",
                "reason": "Possible commercial information detected",
            }

    return {
        "decision": "ALLOW",
        "category": "COMMERCIAL",
        "reason": None,
    }


# ============================================================
# ФОРМИРОВАНИЕ РЕЗУЛЬТАТА ОБНАРУЖЕНИЯ
# ============================================================

def _make_finding(rule):
    """
    Создаёт безопасную информацию об обнаруженной угрозе.

    Сам найденный пароль, токен или ключ сюда не записывается.
    """

    return {
        "rule_id": rule.get("id"),
        "rule_name": rule["name"],
        "category": rule["category"],
        "severity": rule["severity"],
        "action": rule["action"],
    }


# ============================================================
# ОСНОВНАЯ ФУНКЦИЯ ПРОВЕРКИ
# ============================================================

def scan_text(text, direction="request", rules=None):
    """
    Проверяет текст запроса или ответа LLM.

    direction:
        request  - входящий запрос пользователя;
        response - ответ языковой модели.

    rules:
        список правил, загруженных из базы данных.

    Если rules=None, используются DEFAULT_RULES.

    Функция только проверяет текст.
    Она не изменяет его и не выполняет маскирование.
    """

    # Проверяем тип входных данных.
    if not isinstance(text, str):
        return {
            "decision": "BLOCK",
            "blocked": True,
            "direction": direction,
            "findings": [],
            "error": "Неверный тип входных данных",
        }

    # Проверяем направление проверки.
    if direction not in ALLOWED_DIRECTIONS:
        return {
            "decision": "BLOCK",
            "blocked": True,
            "direction": direction,
            "findings": [],
            "error": "Неверное направление проверки",
        }

    # Если правила не передали, используем стандартные.
    if rules is None:
        rules = DEFAULT_RULES

    if not isinstance(rules, (list, tuple)):
        return {
            "decision": "BLOCK",
            "blocked": True,
            "direction": direction,
            "findings": [],
            "error": "Список правил имеет неверный формат",
        }

    findings = []

    # Проверяем каждое правило.
    for rule in rules:

        # Некорректные правила не используем.
        if not validate_rule(rule):
            continue

        # Выключенные правила пропускаем.
        if not rule["enabled"]:
            continue

        try:
            pattern = _compile_pattern(rule["pattern"])
            match = pattern.search(text)
        except (re.error, TypeError):
            continue

        if match:
            findings.append(_make_finding(rule))

    # Дополнительно проверяем коммерческий контекст.
    commercial_result = check_commercial_context(text)

    if commercial_result["decision"] in ["BLOCK", "WARN"]:
        findings.append({
            "rule_id": None,
            "rule_name": "commercial_context",
            "category": "COMMERCIAL",
            "severity": (
                "CRITICAL"
                if commercial_result["decision"] == "BLOCK"
                else "HIGH"
            ),
            "action": commercial_result["decision"],
        })

    # Определяем итоговое решение.
    decision = "ALLOW"

    for finding in findings:

        if finding["action"] == "BLOCK":
            decision = "BLOCK"
            break

        if finding["action"] == "WARN":
            decision = "WARN"
    return {
        "decision": decision,
        "blocked": decision == "BLOCK",
        "findings": findings,
        "direction": direction
    }


# ============================================================
# ДОПОЛНИТЕЛЬНЫЕ ФУНКЦИИ ДЛЯ ПРОВЕРКИ
# ============================================================

def check_request_confidentiality(text, rules=None):
    """Проверяет входящий запрос пользователя."""
    return scan_text(
        text=text,
        direction="request",
        rules=rules,
    )


def check_response_confidentiality(text, rules=None):
    """Проверяет ответ языковой модели."""
    return scan_text(
        text=text,
        direction="response",
        rules=rules,
    )
