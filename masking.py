from dataclasses import dataclass
import re

import phonenumbers
from datetime import datetime
from natasha import Segmenter, NewsEmbedding, NewsNERTagger, Doc
@dataclass (repr=False)
class PIIEntity:
    entity_type: str # тип персональных данных: почта, фио, телефон и тд
    value: str # сами данные
    start: int
    end: int # где в запросе содержится ПД (конечный индекс не вкл)
    source: str # способ обнаружения. В дальнейшем применяется для удаления пересечений
    validation_status: str  = "UNKNOWN" #проверка на валидность. нужно для того, чтобы ошибочные данные все равно маскировались, но маскировались не все подряд цифры
@dataclass (repr=False)
class MaskingResult:
    masked_text: str # значение маскировки (обезличенная информация)
    mapping: dict[str, str] # соответствие маскировки и ПД
    masked_count: int # статистика выполненных замен для БД

@dataclass (repr=False)
class RegexRule:
    pattern: str
    country: str | None = None
    active: bool = True
segmenter = Segmenter()
embedding = NewsEmbedding()
ner_tagger = NewsNERTagger(embedding)
def build_patterns(rows): #получаем строки из БД
    patterns = {}
    for row in rows:
        if row.pattern is None:
            continue
        if row.category not in patterns:
            patterns[row.category] = []
        rule = RegexRule(
            pattern=row.pattern,
            country=row.country,
            active=row.enabled
        )
        patterns[row.category].append(rule)
    return patterns
def build_settings(rows):
    settings = {}

    for row in rows:
        if row.category not in settings:
            settings[row.category] = row.enabled
        else:
            settings[row.category] = settings[row.category] or row.enabled

    return settings
def build_ner_settings(rows):
    ner_settings = {}
    for row in rows:
        if row.pattern is None:
            ner_settings[row.category] = row.enabled
    return ner_settings
# PATTERNS = {
#     "EMAIL": r"[a-zA-Z0-9._+-]+@([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}",
#     "PHONE": r"(?<![\d+])(?:\+7|8)(?:[ ()-]*[0-9]){10}(?!\d)",
#     "INN": r"(?<!\d)[0-9](?:[ ]*[0-9]){11}(?!\d)",
#     "SNILS": r"(?<!\d)[0-9](?:[ -]*[0-9]){10}(?!\d)",
#     "PASSPORT": r"(?<!\d)[0-9](?:[ -]*[0-9]){9}(?!\d)",
#     "BANK_CARD": r"(?<!\d)[0-9](?:[ -]*[0-9]){12,18}(?!\d)",
#     "IP_ADDRESS": r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\d.])",
#     "BANK_ACCOUNT": r"(?<!\d)[0-9](?:[ ]*[0-9]){19}(?!\d)",
#     "BIRTH_DATE": r"(?<!\d)[0-9]{1,2}[./-][0-9]{1,2}[./-][0-9]{4}(?!\d)",
#     "ADDRESS": (
#     r"(?i)\b(?:ул\.|улица|проспект|пр-т|переулок|пер\.|бульвар|шоссе)\s+"
#     r"[А-Яа-яЁё0-9-]+(?:[ \t]+[А-Яа-яЁё0-9-]+){0,3}"
#     r"(?:,\s*(?:д\.|дом)?\s*[0-9]+[А-Яа-яЁё]?(?:/[0-9]+)?)?"
#     r"(?:,\s*(?:корпус|корп\.|к\.)\s*[0-9]+)?"
#     r"(?:,\s*(?:кв\.|квартира)\s*[0-9]+)?"
# )
# }

PATTERNS = {
    "EMAIL": [
        RegexRule(
            pattern=r"[a-zA-Z0-9._+-]+@([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}"
        )
    ],
    "PHONE": [
    RegexRule(
        pattern=r"(?<![\d+])\+[1-9](?:[ ()-]*[0-9]){6,14}(?![ ()-]*\d)",
        country=None
    ),
    RegexRule(
        pattern=r"(?<![\d+])8(?:[ ()-]*[0-9]){10}(?![ ()-]*\d)",
        country="RU"
    )
],
    "INN": [
        RegexRule(
            pattern=r"(?<!\d)[0-9](?:[ ]*[0-9]){11}(?!\d)",
            country="RU"
        )
    ],

    "SNILS": [
        RegexRule(
            pattern=r"(?<!\d)[0-9](?:[ -]*[0-9]){10}(?!\d)",
            country="RU"
        )
    ],
    "PASSPORT": [
        RegexRule(
            pattern=r"(?<!\d)[0-9](?:[ -]*[0-9]){9}(?!\d)",
            country="RU"
        ),
        RegexRule(
            pattern=r"(?<!\d)[0-9](?:[ -]*[0-9]){8}(?!\d)",
            country="RU"
        ),
        RegexRule(
            pattern=r"\b[A-Za-z][0-9]{8}\b",
            country="KZ"
        ),
        RegexRule(
            pattern=r"\b[A-Za-z]{2}[0-9]{7}\b",
            country="BY"
        ),
        RegexRule(
            pattern=r"\b[A-Za-z]{2}[0-9]{7}\b",
            country="AM"
        ),
        RegexRule(
            pattern=r"\bID[0-9]{7}\b",
            country="KG"
        )
    ],

    "BANK_CARD": [
        RegexRule(
            pattern=r"(?<!\d)[0-9](?:[ -]*[0-9]){12,18}(?!\d)"
        )
    ],

    "IP_ADDRESS": [
        RegexRule(
            pattern=r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\d.])"
        )
    ],

    "BANK_ACCOUNT": [
        RegexRule(
            pattern=r"(?<!\d)[0-9](?:[ ]*[0-9]){19}(?!\d)",
            country="RU"
        )
    ],
    "BIRTH_DATE": [
        RegexRule(
            pattern=r"(?<!\d)[0-9]{1,2}[./-][0-9]{1,2}[./-][0-9]{4}(?!\d)"
        )
    ],
    "ADDRESS": [
        RegexRule(
            pattern=(
                r"(?i)\b(?:ул\.|улица|проспект|пр-т|переулок|пер\.|бульвар|шоссе)\s+"
                r"[А-Яа-яЁё0-9-]+(?:[ \t]+[А-Яа-яЁё0-9-]+){0,3}"
                r"(?:,\s*(?:д\.|дом)?\s*[0-9]+[А-Яа-яЁё]?(?:/[0-9]+)?)?"
                r"(?:,\s*(?:корпус|корп\.|к\.)\s*[0-9]+)?"
                r"(?:,\s*(?:кв\.|квартира)\s*[0-9]+)?"
            ),
            country="RU"
        )
    ]
}
#регулярные выражения для поиска ПД
def validate_phone(phone: str, country=None):
    try:
        number = phonenumbers.parse(phone, country)
        if country is not None:
            return phonenumbers.is_valid_number_for_region(
                number, country
            )
        else:
            return phonenumbers.is_valid_number(number)
    except phonenumbers.NumberParseException:
        return False


# приведение записи телефона к общему виду
def calculate_control_digit(digits, weights):
    total = 0
    for i in range(len(weights)):
        total = total + digits[i] * weights[i]
    return total%11%10 #функция вычисляет контрольную цифру ИНН
def validate_inn(inn: str, country=None): # приведение записи ИНН к общему виду
    normalized = re.sub(r"\D", "", inn)
    if len(normalized) != 12:
        return False
    digits = []
    for i in range(len(normalized)):
        digits.append(int(normalized[i]))
    weights1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
    weights2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
    control1 = calculate_control_digit(digits, weights1)
    control2 = calculate_control_digit(digits, weights2)
    return control1 == digits[10] and control2 == digits[11]
def validate_snils(snils: str, country=None ):
    normalized = re.sub(r"\D", "", snils)
    if len(normalized) != 11:
        return False
    digits = []
    for i in range(len(normalized)):
        digits.append(int(normalized[i]))
    weights = [9, 8, 7, 6, 5, 4, 3, 2, 1]
    total = 0
    for i in range(len(weights)):
        total = total + digits[i] * weights[i]
    control = total % 101
    if control == 100:
        control = 0
    return control == digits[9] * 10 + digits[10]
def validate_passport(text, start, end): # паспорт ищем по контексту, тк контрольной суммы/ четких правил нет
    context_start = max(0, start - 50)
    context_end = min(len(text), end + 50)
    context = text[context_start:context_end]
    context = context.lower()
    keywords = ["паспорт", "серия", "passport"]
    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_bank_card(card, country=None):
    normalized = re.sub(r"\D", "", card)
    if len(normalized) < 13 or len(normalized) > 19:
        return False
    digits = []
    for i in range(len(normalized)):
        digits.append(int(normalized[i]))
    total = 0
    position = 0
    for i in range(len(digits) - 1, -1, -1):
        digit = digits[i]
        if position % 2 == 1:
            digit = digit * 2
            if digit > 9:
                digit = digit - 9
        total = total + digit
        position = position + 1
    return total % 10 == 0
def validate_ip(ip,country=None):
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    for i in range(len(parts)):
        number = int(parts[i])
        if number < 0 or number > 255:
            return False
    return True
def validate_bank_context(text, start, end):
    context_start = max(0, start - 50)
    context_end = min(len(text), end + 50)
    context = text[context_start:context_end]
    context = context.lower()
    keywords = ["счёт", "счет", "р/с", "account"]
    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_workplace_context(text, start, end):
    context_start = max(0, start - 50)
    context_end = min(len(text), end + 50)
    context = text[context_start:context_end]
    context = context.lower()
    keywords = ["работаю", "работает", "работал",
                "работодатель", "устроился", "устроилась",
                "место работы", "сотрудник"]
    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_birth_place(text, start, end):
    context_start = max(0, start - 50)
    context_end = min(len(text), end + 50)
    context = text[context_start:context_end]
    context = context.lower()
    keywords = ["родился", "родилась",
                "место рождения", "уроженец",
                "уроженка", "родом из"]
    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_birth_date(date,country=None):
    normalized = date.replace("/", ".").replace("-", ".")
    try:
        parsed_date = datetime.strptime(normalized, "%d.%m.%Y")
        return parsed_date.date() <= datetime.now().date()
    except ValueError:
        return False
def validate_birth_date_context(text, start, end):
    context_start = max(0, start - 50)
    context_end = min(len(text), end + 50)
    context = text[context_start:context_end]
    context = context.lower()
    keywords = ["дата рождения", "родился", "родилась",
                "года рождения", "д.р.", "день рождения"]
    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_address_context(text, start, end):
    context_start = max(0, start - 50)
    context_end = min(len(text), end + 50)
    context = text[context_start:context_end]
    context = context.lower()

    keywords = ["живу", "проживаю", "проживает",
                "место проживания", "адрес",
                "прописан", "прописана", "регистрация"]

    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_invalid_context(text, start, end, entity_type):
    context_start = max(0, start - 50)
    context_end = min(len(text), end + 50)
    context = text[context_start:context_end]
    context = context.lower()
    keywords = {"INN":["инн", "идентификационный номер"], "SNILS": ["снилс", "страховой номер"], "BANK_CARD": ["номер карты", "банковская карта"], "PHONE": ["телефон", "номер телефона", "мобильный", "phone", "тел."],
    "IP_ADDRESS": ["ip", "ip-адрес", "айпи"],
    "BIRTH_DATE": ["дата рождения", "родился", "родилась",
                   "года рождения", "д.р.", "день рождения"] }
    for keyword in keywords.get(entity_type, []):
        if keyword in context:
            return True
    return False
VALIDATORS = {
    "PHONE": validate_phone,
    "INN": validate_inn,
    "SNILS": validate_snils,
    "BANK_CARD": validate_bank_card,
    "IP_ADDRESS": validate_ip,
    "BIRTH_DATE": validate_birth_date
}
CONTEXT_VALIDATORS = {
    "PASSPORT": validate_passport,
    "BANK_ACCOUNT": validate_bank_context,
    "BIRTH_DATE": validate_birth_date_context
}
def detect_regex(text: str, patterns):
    entities = []
    for entity_type, rules in patterns.items():
        for rule in rules:
            if not rule.active:
                continue
            for match in re.finditer(rule.pattern, text):
                value = match.group()
                validation_status = "UNKNOWN"
                if entity_type in VALIDATORS:
                    if not VALIDATORS[entity_type](value, rule.country):
                        validation_status = "INVALID"
                    else:
                        validation_status = "VALID"
                    if validation_status == "INVALID":
                        if not validate_invalid_context(
                                text, match.start(), match.end(), entity_type
                        ):
                            continue
                if entity_type in CONTEXT_VALIDATORS:
                    if not CONTEXT_VALIDATORS[entity_type](text, match.start(), match.end()):
                        continue
                entity = PIIEntity(
                    entity_type=entity_type,
                    value=value,
                    start=match.start(),
                    end=match.end(),
                    source="REGEX",
                validation_status=validation_status)
                entities.append(entity)
    return entities
def detect_ner(text: str):
    entities = []
    doc = Doc(text)
    doc.segment(segmenter)
    doc.tag_ner(ner_tagger)
    for match in doc.spans:
        if match.type == "PER":
            entity = PIIEntity(
                entity_type="PERSON",
                value=match.text,
                start=match.start,
                end=match.stop,
                source="NER"
            )
            entities.append(entity)
        elif match.type == "ORG":
            if validate_workplace_context(text, match.start, match.stop):
                entity = PIIEntity(
                    entity_type="WORKPLACE",
                    value=match.text,
                    start=match.start,
                    end=match.stop,
                    source="NER"
                )
                entities.append(entity)
        elif match.type == "LOC":
            if validate_birth_place(text, match.start, match.stop):
                entity = PIIEntity(
                    entity_type="BIRTH_PLACE",
                    value=match.text,
                    start=match.start,
                    end=match.stop,
                    source="NER"
                )
                entities.append(entity)
            elif validate_address_context(text, match.start, match.stop):
                entity = PIIEntity(
                entity_type="ADDRESS",
                value=match.text,
                start=match.start,
                end=match.stop,
                source="NER"
            )
                entities.append(entity)
    return entities
def edin_entities(text, regex_entities, ner_entities):
    entities = regex_entities + ner_entities
    entities.sort(key=lambda entity: entity.start)
    result = []
    for entity in entities:
        if len(result) == 0:
            result.append(entity)
            continue
        previous = result[-1]
        gap = text[previous.end:entity.start]
        if (previous.entity_type == "ADDRESS"
                and entity.entity_type == "ADDRESS"
                and previous.end <= entity.start
                and len(gap) <= 5
                and gap.strip(" ,\t") == ""):
            previous.end = entity.end
            previous.value = text[previous.start:previous.end]
            previous.source = "MERGED"
            continue
        if entity.start >= previous.end:
            result.append(entity)
            continue
        if entity.end <= previous.end:
            continue
        previous.end = entity.end
        previous.value = text[previous.start:previous.end]
        previous.source = "MERGED"
    return result
def mask_pii(text, entities):
    offset = 0
    counters = {}
    used_markers = {}
    mapping = {}
    masked_text = text
    masked_count = 0
    for entity in entities:
        entity_type = entity.entity_type
        key = (entity_type, entity.value)
        if key in used_markers:
            marker = used_markers[key]
        else:
            if entity_type not in counters:
                counters[entity_type] = 1
            else:
                counters[entity_type] += 1

            marker = f"[{entity_type}_{counters[entity_type]}]"
            used_markers[key] = marker
            mapping[marker] = entity.value

        start = entity.start + offset
        end = entity.end + offset
        masked_text = (
            masked_text[:start] + marker + masked_text[end:]
        )
        offset += len(marker) - (entity.end - entity.start)
        masked_count += 1
    return MaskingResult(
        masked_text=masked_text,
        mapping=mapping,
        masked_count=masked_count
    )
def restore_pii(text, mapping):
    for marker, value in mapping.items():
        text = text.replace(marker, value)
    return text
def filter_entities(entities, settings):
    # для настроек. В настройках должно выбираться,
    # какие данные скрываются, какие - нет.
    # П умолчанию скрываем все. Настройки хранятся в словаре: тип ПДн - True/False
    result = []
    for entity in entities:
        if settings.get(entity.entity_type, True):
            result.append(entity)
    return result
def masking(text, settings,patterns, ner_settings):
    regex_entities = detect_regex(text,patterns)
    ner_entities = detect_ner(text)
    regex_entities = filter_entities(regex_entities, settings)
    ner_entities = filter_entities(ner_entities, settings)
    ner_entities = filter_entities(ner_entities, ner_settings)
    entities = edin_entities(text, regex_entities, ner_entities)
    return mask_pii(text, entities)
