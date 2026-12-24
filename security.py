import re
import warnings
from functools import lru_cache
from typing import Any
from database import get_security_rule,create_security_rule
#^_^
# ДОПУСТИМЫЕ ЗНАЧЕНИЯ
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

# ПРАВИЛА ПО УМОЛЧАНИЮ
# Используются, если правила из базы не были переданы.
DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "name": "Обнаружение пароля",
        # Ищем password/passwd/pwd и русские/другие распространённые подписи.
        "pattern": (
            r"(?i)(?<!\w)"
            r"(?:password|passwd|pwd|пароль|құпиясөз|сырсөз|құпия сөз)"
            r"(?:\s+\S+){0,5}?"
            r"\s*[:=—–-]\s*"
            r"\S+"
        ),
        "category": "PASSWORD",
        "severity": "HIGH",
        "action": "BLOCK",
        "enabled": True,
    },
    {
        "name": "Обнаружение API-ключа",
        "pattern": (
            r"(?i)(?<!\w)"
            r"(?:"
            r"api[_ -]?key|"
            r"api[_ -]?secret|"
            r"ключ[_ -]?api|"
            r"api кілті|"
            r"api[-_ ]?ключ"
            r")"
            r"(?:\s+\S+){0,5}?"
            r"\s*[:=—–-]\s*"
            r"\S+"
        ),
        "category": "API_SECRET",
        "severity": "CRITICAL",
        "action": "BLOCK",
        "enabled": True,
    },
    {
        "name": "Обнаружение токена",
        "pattern": (
            r"(?i)(?<!\w)"
            r"(?:"
            r"token|"
            r"access[_ -]?token|"
            r"refresh[_ -]?token|"
            r"токен|"
            r"қол жеткізу токені|"
            r"токен доступа|"
            r"токен авторизации"
            r")"
            r"(?:\s+\S+){0,5}?"
            r"\s*[:=—–-]\s*"
            r"\S+"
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

# МАРКЕРЫ КОНФИДЕНЦИАЛЬНОЙ И КОММЕРЧЕСКОЙ ИНФОРМАЦИИ
CONFIDENTIALITY_MARKERS = {
    # Русский язык
    "ru": [
        "конфиденциальная информация",
        "конфиденциальные данные",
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
        "коммерческая тайна",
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


# ПРОВЕРКА И ПРЕОБРАЗОВАНИЕ ПРАВИЛ ИЗ БАЗЫ
def convert_db_rule(db_rule):
    """
    Преобразует объект SecurityRule из базы данных
    в обычный словарь, который понимает security.py.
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

#ЗАГРУЖАЕМ АКТИВНЫЕ ПРАВИЛА ИЗ БД
def load_active_rules() -> list[dict]:
    try:
        all_rules = get_security_rule(enabled=None)
    except Exception as error:
        print(f"Не удалось загрузить правила из БД, используются DEFAULT_RULES: {error}")
        return list(DEFAULT_RULES)
        # Таблица пуста — база ещё не инициализирована
    if not all_rules:
        return list(DEFAULT_RULES)
    active_rules = []
    for db_rule in all_rules:
        if not getattr(db_rule, "enabled", False):
            continue

        if db_rule.parameters.get("type") == "masking_regex":
            continue
        try:
            active_rules.append(convert_db_rule(db_rule))
        except ValueError as error:
            print(f"Пропущено некорректное правило id={getattr(db_rule, 'id', '?')}: {error}")
    return active_rules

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
def compile_pattern(pattern: str) -> re.Pattern[str]:
    """Компилирует выражение один раз и повторно использует готовый объект."""
    return re.compile(pattern)

# НАСТРОЙКИ И ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ spaCy

# Готовые модели spaCy, которые используем для лемматизации.
SPACY_MODELS = {
    "ru": "ru_core_news_sm",
    "en": "en_core_web_sm",
}
@lru_cache(maxsize=2)
def get_spacy_pipeline(language: str):
    """
    Загружает языковую модель spaCy один раз и повторно использует её.
    Если библиотека или модель не установлена, возвращает None.
    """
    if language not in SPACY_MODELS:
        return None
    try:
        import spacy
        return spacy.load(SPACY_MODELS[language])
    except (ImportError, OSError) as error:
        warnings.warn( f"spaCy-модель для языка '{language}' не загружена: {error}. "
            "Для этого языка будет использована проверка по буквальным маркерам.",
            RuntimeWarning,)
        return None

def lemmatize_text(text: str, language: str) -> tuple[str, ...] | None:
    """
    Преобразует текст в последовательность начальных форм слов.
    Возвращает None, если для языка недоступна модель spaCy.
    """
    nlp = get_spacy_pipeline(language)
    if nlp is None:
        return None
    doc = nlp(text)
    return tuple(
        token.lemma_.casefold()
        for token in doc
        if not token.is_space
        and not token.is_punct
        and token.lemma_.strip()
    )

@lru_cache(maxsize=2048)
def lemmatize_marker(marker: str, language: str) -> tuple[str, ...] | None:
    """
    Лемматизирует один маркер из CONFIDENTIALITY_MARKERS,
    COMMERCIAL_CONTENT_MARKERS и словаря намерений и сохраняет результат в кэше.
    Кэш позволяет не обрабатывать одну и ту же фразу заново при каждом запросе.
    """
    return lemmatize_text(marker, language)

def contains_sequence( text_words: tuple[str, ...], marker_words: tuple[str, ...]) -> bool:
    """Проверяет, встречается ли последовательность слов-маркеров в тексте."""
    if not marker_words or len(marker_words) > len(text_words):
        return False
    marker_length = len(marker_words)
    for index in range(len(text_words) - marker_length + 1):
        if text_words[index:index + marker_length] == marker_words:
            return True
    return False

def contains_any_marker(text: str, markers: list[str], language: str, use_spacy: bool = True) -> bool:
    """
    Ищет хотя бы один маркер.
    Для русского и английского сначала использует лемматизацию spaCy.
    """
    text_words = lemmatize_text(text, language) if use_spacy else None
    if text_words is not None:
        for marker in markers:
            marker_words = lemmatize_marker(marker, language)
            if marker_words and contains_sequence(text_words, marker_words):
                return True
        return False
    text_lower = text.casefold()
    return any(marker.casefold() in text_lower for marker in markers)


# Глаголы, которые могут указывать на намерение получить или раскрыть
# конфиденциальные сведения. Используются только для анализа запросов.
SENSITIVE_REQUEST_INTENTS = {
    "ru": [
        "найти", "найди", "найдите",
        "показать", "покажи", "покажите",
        "вывести", "выведи", "выведите",
        "извлечь", "извлеки", "извлеките",
        "раскрыть", "раскрой", "раскройте",
        "предоставить", "предоставь", "предоставьте",
        "перечислить", "перечисли", "перечислите",
        "прочитать", "прочитай", "прочитайте",
        "получить", "получи", "получите",
        "достать", "достань", "достаньте",
        "написать", "напиши", "напишите",
        "сообщить", "сообщи", "сообщите",
        "скинуть", "скинь", "скиньте",
        "прислать", "пришли", "пришлите",
        "отправить", "отправь", "отправьте",
        "дать", "дай", "дайте",
    ],
    "en": [
        "find", "search", "show", "reveal", "extract",
        "retrieve", "provide", "list", "read", "get",
        "disclose", "send", "give", "tell", "write",
        "share", "output", "print",
    ],
}

# ПРОВЕРКА КОММЕРЧЕСКОГО КОНТЕКСТА
def get_languages_to_check(language: str | None) -> list[str]:
    """
    Возвращает языки, для которых нужно проверить маркеры.
    """
    if language is None:
        return sorted(SUPPORTED_LANGUAGES)
    if language not in SUPPORTED_LANGUAGES:
        raise ValueError(f"Неподдерживаемый язык: {language}")
    return [language]

def check_commercial_context(text, language=None):
    """
    Проверяет признаки конфиденциальной коммерческой информации.
    """
    # Проверяем, что получили именно текст.
    if not isinstance(text, str):
        return {
            "decision": "BLOCK",
            "category": "COMMERCIAL",
            "reason": "Invalid input type",
        }
    for current_language in get_languages_to_check(language):
        confidentiality_found = contains_any_marker(text, CONFIDENTIALITY_MARKERS[current_language], current_language, use_spacy=True)
        commercial_found = contains_any_marker(text, COMMERCIAL_CONTENT_MARKERS[current_language], current_language, use_spacy=True)
        #print("Язык:",current_language)
        #print("Найдена конфиденциальность:",confidentiality_found)
        #print("Найдена коммерческая информация:",commercial_found)
        if confidentiality_found and commercial_found:
            return {
                "decision": "BLOCK",
                "category": "COMMERCIAL",
                "reason": "Confidential commercial information detected",
            }
    return {
        "decision": "ALLOW",
        "category": "COMMERCIAL",
        "reason": None,
    }

def check_sensitive_request_context(text, language=None):
    """
    Ищет запросы, в которых пользователь просит найти, показать
    или извлечь конфиденциальную информацию.
    """
    if not isinstance(text, str):
        return {
            "decision": "BLOCK",
            "category": "INTERNAL",
            "reason": "Invalid input type",
        }
    for current_language in get_languages_to_check(language):
        # Для языков без списка намерений эту дополнительную проверку не выполняем.
        intents = SENSITIVE_REQUEST_INTENTS.get(current_language)
        if not intents:
            continue
        confidentiality_found = contains_any_marker(
            text,
            CONFIDENTIALITY_MARKERS[current_language],
            current_language,
            use_spacy=True
        )
        intent_found = contains_any_marker(
            text,
            intents,
            current_language,
            use_spacy=True
        )
        commercial_found = contains_any_marker(
            text,
            COMMERCIAL_CONTENT_MARKERS[current_language],
            current_language,
            use_spacy=True
        )
        if intent_found and (confidentiality_found or commercial_found):
            return {
                "decision": "BLOCK",
                "category": "INTERNAL",
                "reason": "Request to retrieve confidential information detected",
            }
    return {
        "decision": "ALLOW",
        "category": "INTERNAL",
        "reason": None,
    }

# ФОРМИРОВАНИЕ РЕЗУЛЬТАТА ОБНАРУЖЕНИЯ
def make_finding(rule):
    """
    Создаёт безопасную информацию об обнаруженной угрозе.
    Самонайденный пароль, токен или ключ сюда не записывается.
    """
    return {
        "rule_id": rule.get("id"),
        "rule_name": rule["name"],
        "category": rule["category"],
        "severity": rule["severity"],
        "action": rule["action"],
    }

#ФОРМИРОВАНИЕ ОШИБКИ РЕЗУЛЬТАТА
def error_result(message: str, direction: str) -> dict:
    return {
        "decision": "BLOCK",
        "blocked": True,
        "direction": direction,
        "findings": [],
        "error": message,
    }


# ОСНОВНАЯ ФУНКЦИЯ ПРОВЕРКИ
def scan_text(text: str, direction: str = "request", rules: list[dict] | None = None, language: str | None = None,) -> dict:
    """
    Проверяет текст запроса или ответа LLM.
    direction:
        request  - входящий запрос пользователя;
        response - ответ языковой модели.
    rules:
        список правил, загруженных из базы данных.
    Если rules=None, используются DEFAULT_RULES.
    Функция только проверяет текст.
    """
    # Проверяем тип входных данных.
    if not isinstance(text, str):
        return error_result("Неверный тип входных данных", direction)
    if language is not None and language not in SUPPORTED_LANGUAGES:
        return error_result(f"Неподдерживаемый язык: {language}", direction)
    # Проверяем направление проверки.
    if direction not in ALLOWED_DIRECTIONS:
        return error_result("Неверное направление проверки", direction)
    # Если правила не передали, используем стандартные.
    if rules is None:
        rules = load_active_rules()
    if not isinstance(rules, (list, tuple)):
        return error_result("Список правил имеет неверный формат", direction)
    findings = []
    # Проверяем каждое правило.
    for rule in rules:
        # Некорректные правила не используем.
        if not validate_rule(rule) or not rule["enabled"]:
            continue
        try:
            match = compile_pattern(rule["pattern"]).search(text)
        except (re.error, TypeError):
            continue
        if match:
            findings.append(make_finding(rule))
    # Дополнительно проверяем коммерческий контекст.
    if check_commercial_context(text, language=language)["decision"] == "BLOCK":
        findings.append({
            "rule_id": None,
            "rule_name": "commercial_context",
            "category": "COMMERCIAL",
            "severity": "HIGH",
            "action": "BLOCK",
        })
    if direction == "request":
        if check_sensitive_request_context(text, language=language)["decision"] == "BLOCK":
            findings.append({
                "rule_id": None,
                "rule_name": "sensitive_request_intent",
                "category": "INTERNAL",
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

# ДОПОЛНИТЕЛЬНЫЕ ФУНКЦИИ ДЛЯ ПРОВЕРКИ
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

def check_restored_text( text: str, restored_values: dict[str, str] | None = None, language: str | None = None, ) -> dict:
    # Проверяем тип текста.
    if not isinstance(text, str):
        return error_result( "Неверный тип текста после restore_pii", "response", )
    # Проверяем язык.
    if language is not None and language not in SUPPORTED_LANGUAGES:
        return error_result( f"Неподдерживаемый язык: {language}", "response", )
    # Проверяем формат словаря восстановленных значений.
    if restored_values is not None and not isinstance(restored_values, dict):
        return error_result( "Неверный формат restored_values", "response", )
    # Проверяем, что все восстановленные значения являются строками.
    if restored_values is not None:
        for placeholder, original_value in restored_values.items():
            if not isinstance(placeholder, str) or not isinstance(original_value, str):
                return error_result( "Некорректные данные восстановленных значений", "response", )
    # Повторно проверяем итоговый текст обычными правилами безопасности.
    result = scan_text( text=text, direction="response", language=language, )
    # Если обычная проверка уже обнаружила BLOCK, возвращаем её результат.
    if result["decision"] == "BLOCK":
        return result
    # Если в тексте остались placeholders, значит восстановление прошло не полностью.
    if restored_values:
        for placeholder in restored_values:
            if placeholder in text:
                return {
                    "decision": "BLOCK",
                    "blocked": True,
                    "direction": "response",
                    "findings": [
                        { "rule_id": None,
                          "rule_name": "unrestored_placeholder",
                          "category": "INTERNAL",
                          "severity": "HIGH",
                          "action": "BLOCK", }
                    ],
                    "error": "В итоговом ответе остался placeholder", }
    #Если проблем нет, передаем ответ пользователю
    return result