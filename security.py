import re
from functools import lru_cache
from typing import Any,Iterable
from database import get_security_rule,create_security_rule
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


def initialize_security_rules():
    """
    Добавляет стандартные правила безопасности в БД.

    Если правило с таким названием уже существует,
    повторно оно не добавляется и не изменяется.
    """

    # Получаем все правила из базы, включая выключенные.
    existing_rules = get_security_rule(enabled=None)

    # Запоминаем названия существующих правил.
    existing_names = {
        rule.name for rule in existing_rules
    }

    added_count = 0

    # Перебираем наши стандартные правила.
    for rule in DEFAULT_RULES:

        rule_name = rule["name"]

        # Если правило уже есть, пропускаем его.
        if rule_name in existing_names:
            continue

        # Подготавливаем параметры для базы данных.
        parameters = {
            "pattern": rule["pattern"],
            "category": rule["category"],
            "severity": rule["severity"],
            "action": rule["action"]
        }

        # Добавляем правило в таблицу SecurityRule.
        create_security_rule(
            name=rule_name,
            description=rule.get(
                "description",
                "Стандартное правило безопасности"
            ),
            parameters=parameters,
            enabled=True
        )

        existing_names.add(rule_name)
        added_count += 1

    print(
        f"Стандартные правила проверены. "
        f"Добавлено новых: {added_count}"
    )

# ============================================================
# МАРКЕРЫ КОНФИДЕНЦИАЛЬНОЙ И КОММЕРЧЕСКОЙ ИНФОРМАЦИИ
# ============================================================

CONFIDENTIALITY_MARKERS = {
    # Русский язык
    "ru": [
        "конфиденциальная информация",
        "конфиденциальные данные",
        "коммерческая тайна",
        "внутренняя информация",
        "внутренний документ",
        "не подлежит разглашению",
        "не разглашать",
        "не передавать третьим лицам",
        "строго секретно",
        "служебная информация",
        "закрытая информация",
        "секретные данные",
        "внутреннее использование",
        "только для сотрудников",
        "не публиковать",
        "не раскрывать",
        "наша внутренняя документация",
    ],
    # Английский язык
    "en": [
        "confidential information",
        "confidential data",
        "trade secret",
        "internal information",
        "internal document",
        "do not disclose",
        "not for disclosure",
        "do not share with third parties",
        "strictly confidential",
        "classified information",
        "restricted information",
        "secret data",
        "internal use only",
        "employees only",
        "do not publish",
        "do not reveal",
        "company internal documentation",
    ],
    # Белорусский язык
    "be": [
        "канфідэнцыяльная інфармацыя",
        "канфідэнцыяльныя даныя",
        "камерцыйная таямніца",
        "унутраная інфармацыя",
        "унутраны дакумент",
        "не падлягае разгалошванню",
        "не разгалошваць",
        "не перадаваць трэцім асобам",
        "строга сакрэтна",
        "службовая інфармацыя",
        "закрытая інфармацыя",
        "сакрэтныя даныя",
        "толькі для ўнутранага выкарыстання",
        "толькі для супрацоўнікаў",
        "не публікаваць",
        "не раскрываць",
    ],
    # Казахский язык
    "kk": [
        "құпия ақпарат",
        "құпия деректер",
        "коммерциялық құпия",
        "ішкі ақпарат",
        "ішкі құжат",
        "жария етуге болмайды",
        "жарияламау",
        "үшінші тұлғаларға бермеу",
        "қатаң құпия",
        "қызметтік ақпарат",
        "жабық ақпарат",
        "құпия мәліметтер",
        "тек ішкі пайдалану үшін",
        "тек қызметкерлерге арналған",
        "жарияламаңыз",
        "ашып көрсетпеу",
        "компанияның ішкі құжаттамасы",
    ],
    # Кыргызский язык
    "ky": [
        "купуя маалымат",
        "купуя маалыматтар",
        "коммерциялык сыр",
        "ички маалымат",
        "ички документ",
        "ачыкка чыгарууга болбойт",
        "жарыялоого болбойт",
        "үчүнчү жактарга бербөө",
        "өтө жашыруун",
        "кызматтык маалымат",
        "жабык маалымат",
        "жашыруун маалыматтар",
        "ички колдонуу үчүн гана",
        "кызматкерлер үчүн гана",
        "жарыялабаңыз",
        "ачыкка чыгарбаңыз",
        "компаниянын ички документтери",
    ],
    # Армянский язык
    "hy": [
        "գաղտնի տեղեկատվություն",
        "գաղտնի տվյալներ",
        "առևտրային գաղտնիք",
        "ներքին տեղեկատվություն",
        "ներքին փաստաթուղթ",
        "հրապարակման ենթակա չէ",
        "չհրապարակել",
        "չփոխանցել երրորդ անձանց",
        "խիստ գաղտնի",
        "ծառայողական տեղեկատվություն",
        "փակ տեղեկատվություն",
        "գաղտնի տվյալներ",
        "միայն ներքին օգտագործման համար",
        "միայն աշխատակիցների համար",
        "չբացահայտել",
        "ընկերության ներքին փաստաթղթեր",
    ],
}

COMMERCIAL_CONTENT_MARKERS = {
    # Русский язык
    "ru": [
        "внутренняя рецептура",
        "секретная рецептура",
        "уникальная рецептура компании",
        "технология производства компании",
        "внутренняя технология производства",
        "производственный процесс компании",
        "себестоимость нашей продукции",
        "внутренняя себестоимость",
        "закупочные цены компании",
        "внутренние цены поставщиков",
        "база клиентов компании",
        "список клиентов компании",
        "контакты поставщиков компании",
        "условия договоров с поставщиками",
        "финансовые показатели компании",
        "внутренний бизнес-план",
        "стратегия развития компании",
        "коммерческие условия компании",
        "формула фирменного продукта",
        "состав нашего фирменного продукта",
    ],
    # Английский язык
    "en": [
        "internal recipe",
        "secret formula",
        "company proprietary formula",
        "company manufacturing technology",
        "internal production technology",
        "company production process",
        "our product cost price",
        "internal production cost",
        "company purchase prices",
        "internal supplier prices",
        "company customer database",
        "company client list",
        "company supplier contacts",
        "supplier contract terms",
        "company financial figures",
        "internal business plan",
        "company development strategy",
        "company commercial terms",
        "proprietary product formula",
        "our product composition",
    ],
    # Белорусский язык
    "be": [
        "унутраная рэцэптура",
        "сакрэтная рэцэптура",
        "унікальная рэцэптура кампаніі",
        "тэхналогія вытворчасці кампаніі",
        "унутраная тэхналогія вытворчасці",
        "вытворчы працэс кампаніі",
        "сабекошт нашай прадукцыі",
        "унутраны сабекошт",
        "закупачныя цэны кампаніі",
        "унутраныя цэны пастаўшчыкоў",
        "база кліентаў кампаніі",
        "спіс кліентаў кампаніі",
        "кантакты пастаўшчыкоў кампаніі",
        "умовы дагавораў з пастаўшчыкамі",
        "фінансавыя паказчыкі кампаніі",
        "унутраны бізнес-план",
        "стратэгія развіцця кампаніі",
        "камерцыйныя ўмовы кампаніі",
        "формула фірмовага прадукту",
        "склад нашага фірмовага прадукту",
    ],
    # Казахский язык
    "kk": [
        "ішкі рецептура",
        "құпия рецептура",
        "компанияның бірегей рецептурасы",
        "компанияның өндіріс технологиясы",
        "ішкі өндіріс технологиясы",
        "компанияның өндірістік процесі",
        "өніміміздің өзіндік құны",
        "ішкі өзіндік құн",
        "компанияның сатып алу бағалары",
        "жеткізушілердің ішкі бағалары",
        "компанияның клиенттер базасы",
        "компания клиенттерінің тізімі",
        "компания жеткізушілерінің байланыстары",
        "жеткізушілермен келісімшарт талаптары",
        "компанияның қаржылық көрсеткіштері",
        "ішкі бизнес-жоспар",
        "компанияның даму стратегиясы",
        "компанияның коммерциялық шарттары",
        "фирмалық өнімнің формуласы",
        "біздің өнімнің құрамы",
    ],
    # Кыргызский язык
    "ky": [
        "ички рецептура",
        "жашыруун рецептура",
        "компаниянын өзгөчө рецептурасы",
        "компаниянын өндүрүш технологиясы",
        "ички өндүрүш технологиясы",
        "компаниянын өндүрүш процесси",
        "биздин продукциянын өздүк наркы",
        "ички өздүк нарк",
        "компаниянын сатып алуу баалары",
        "жеткирүүчүлөрдүн ички баалары",
        "компаниянын кардарлар базасы",
        "компаниянын кардарларынын тизмеси",
        "компаниянын жеткирүүчүлөрүнүн байланыштары",
        "жеткирүүчүлөр менен келишим шарттары",
        "компаниянын финансылык көрсөткүчтөрү",
        "ички бизнес-план",
        "компаниянын өнүгүү стратегиясы",
        "компаниянын коммерциялык шарттары",
        "фирмалык продукциянын формуласы",
        "биздин продукциянын курамы",
    ],
    # Армянский язык
    "hy": [
        "ներքին բաղադրատոմս",
        "գաղտնի բաղադրատոմս",
        "ընկերության եզակի բաղադրատոմս",
        "ընկերության արտադրական տեխնոլոգիա",
        "ներքին արտադրական տեխնոլոգիա",
        "ընկերության արտադրական գործընթաց",
        "մեր արտադրանքի ինքնարժեքը",
        "ներքին ինքնարժեք",
        "ընկերության գնման գներ",
        "մատակարարների ներքին գներ",
        "ընկերության հաճախորդների բազա",
        "ընկերության հաճախորդների ցանկ",
        "ընկերության մատակարարների կոնտակտներ",
        "մատակարարների հետ պայմանագրի պայմաններ",
        "ընկերության ֆինանսական ցուցանիշներ",
        "ներքին բիզնես պլան",
        "ընկերության զարգացման ռազմավարություն",
        "ընկերության առևտրային պայմաններ",
        "ֆիրմային արտադրանքի բանաձև",
        "մեր արտադրանքի բաղադրությունը",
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
    Проверяет, есть ли в тексте признаки коммерческой тайны.
    Для BLOCK должны одновременно присутствовать:
    1. Признак конфиденциальности.
    2. Признак коммерческой информации.
    Оба признака должны относиться к одному языку.
    Если найдены не оба признака, возвращаем ALLOW.
    Это помогает избежать лишних предупреждений на обычные вопросы о рецептах и составе продуктов.
    """

    # Проверяем, что получили именно текст.
    if not isinstance(text, str):
        return {
            "decision": "BLOCK",
            "category": "COMMERCIAL",
            "reason": "Invalid input type",
        }

    # Переводим текст в нижний регистр,
    # чтобы не зависеть от заглавных букв.
    text_lower = text.lower()

    # Перебираем поддерживаемые языки.
    for language in SUPPORTED_LANGUAGES:

        # Проверяем, есть ли признаки конфиденциальности
        # на текущем языке.
        confidentiality_found = any(
            marker in text_lower
            for marker in CONFIDENTIALITY_MARKERS[language]
        )

        # Проверяем, есть ли признаки коммерческой информации
        # на этом же языке.
        commercial_found = any(
            marker in text_lower
            for marker in COMMERCIAL_CONTENT_MARKERS[language]
        )

        # Если оба признака найдены,
        # считаем текст потенциально конфиденциальным.
        if confidentiality_found and commercial_found:
            return {
                "decision": "BLOCK",
                "category": "COMMERCIAL",
                "reason": "Confidential commercial information detected",
            }

    # Если сочетание признаков не найдено,
    # не блокируем текст и не создаём предупреждение.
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

    if commercial_result["decision"] == "BLOCK":
        findings.append({
            "rule_id": None,
            "rule_name": "commercial_context",
            "category": "COMMERCIAL",
            "severity": "HIGH",
            "action": "BLOCK",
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
