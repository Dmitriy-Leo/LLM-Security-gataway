from dataclasses import dataclass
import re
import phonenumbers
from datetime import datetime
from natasha import Segmenter, NewsEmbedding, NewsNERTagger, Doc
from functools import lru_cache
@dataclass (repr=False)
class PIIEntity:
    entity_type: str # тип персональных данных: почта, фио, телефон и тд
    value: str # сами данные
    start: int
    end: int # где в запросе содержится ПД (конечный индекс не вкл)
    source: str # способ обнаружения. В дальнейшем применяется для удаления пересечений
    validation_status: str  = "UNKNOWN" #проверка на валидность. нужно для того, чтобы ошибочные данные все равно маскировались, но маскировались не все подряд цифры
    country: str | None = None

@dataclass
class MaskEntity:
    entity: PIIEntity
    marker: str
@dataclass (repr=False)
class MaskingResult:
    masked_text: str # значение маскировки (обезличенная информация)
    mapping: dict[str, str] # соответствие маскировки и ПД
    masked_count: int # статистика выполненных замен для БД
    masked_entities: list[MaskEntity]
@dataclass (repr=False)
class RegexRule:
    pattern: str
    country: str | None = None
    active: bool = True
segmenter = Segmenter()
embedding = NewsEmbedding()
ner_tagger = NewsNERTagger(embedding)
def build_patterns(rows):
    patterns = {}
    for row in rows:
        if row.parameters.get("type") != "masking_regex":
            continue
        category = row.parameters["category"]
        pattern = row.parameters.get("pattern")
        if row.enabled and not validate_pattern(pattern):
            raise ValueError(
                f"Некорректное регулярное выражение: {category}"
            )
        if category not in patterns:
            patterns[category] = []
        rule = RegexRule(
            pattern=pattern,
            country=row.parameters.get("country"),
            active=row.enabled
        )
        patterns[category].append(rule)
    missing = set(PATTERNS.keys()) - set(patterns.keys())
    if missing:
        raise ValueError(
            f"Отсутствуют правила маскировки: {missing}"
        )
    return patterns
def build_settings(rows):
    settings = {}
    for row in rows:
        if row.country is None:
            settings[row.category] = row.enabled
        else:
            settings[(row.category, row.country)] = row.enabled
    return settings
def build_ner_settings(rows):
    ner_settings = {}
    for row in rows:
        if row.pattern is None:
            ner_settings[row.category] = row.enabled
    return ner_settings
VALIDATION_PRIORITY = {
    "VALID": 3,
    "UNKNOWN": 2,
    "INVALID": 1
}
PATTERNS = {
    "EMAIL": [
        RegexRule(
            pattern=(
                r"(?<![A-Za-z0-9.!#$%&'*+/=?^_`{|}~@-])"
                r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
                r"@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
                r"(?![A-Za-z0-9_@-]|\.[A-Za-z0-9-])"
            )
        )
    ],
    "PHONE": [RegexRule(
    pattern=(
        r"(?<![\d+])"
        r"(?:\([2-9][0-9]{2}\)|[2-9][0-9]{2})"
        r"[ .-]*[2-9][0-9]{2}"
        r"[ .-]*[0-9]{4}"
        r"(?![ .-]*\d)"
    ),
    country="US"
), RegexRule(
    pattern=r"(?<![\d+])0(?:[ -]*[0-9]){10}(?![ -]*\d)",
    country="GB"
),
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
            pattern=(
                r"(?<!\d)"
                r"[0-9](?:[ ]*[0-9]){9}"
                r"(?:(?:[ ]*[0-9]){2})?"
                r"(?![ ]*\d)"
            ),
            country="RU"
        )
        ,
    RegexRule(
        pattern=r"\b[0-9]{12}\b",
        country="KZ"
    ),
    RegexRule(
        pattern=r"\b(?:[0-9]{9}|[A-Za-z]{2}[0-9]{7})\b",
        country="BY"
    ),
    RegexRule(
        pattern=r"\b[0-9]{8}\b",
        country="AM"
    ),
    RegexRule(
        pattern=r"\b[0-9]{14}\b",
        country="KG"
    ),
    RegexRule(
        pattern=r"\b(?:[0-9]{9}|[0-9]{3}-[0-9]{2}-[0-9]{4})\b",
        country="US"
    ),
    RegexRule(
        pattern=r"\b[0-9]{10}\b",
        country="GB"
    )
],
    "SNILS": [
    RegexRule(
        pattern=r"(?<!\d)[0-9](?:[ -]*[0-9]){10}(?!\d)",
        country="RU"
    ),
    RegexRule(
        pattern=r"\b[0-9]{7}[A-Za-z][0-9]{3}[A-Za-z]{2}[0-9]\b",
        country="BY"
    ),
    RegexRule(
        pattern=r"\b[0-9]{10}\b",
        country="AM"
    ),
    RegexRule(
        pattern=r"\b[A-Za-z]{2}(?:[ ]*[0-9]){6}[ ]*[A-Za-z]\b",
        country="GB"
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
            pattern=r"\b[A-Za-z]{2}[0-9]{7}\b",
            country="KG"
        )
        , RegexRule(
    pattern=r"\b[0-9]{9}\b",
    country="US"
),
RegexRule(
    pattern=r"\b[A-Za-z][0-9]{8}\b",
    country="US"
),
RegexRule(
    pattern=r"\b[0-9]{9}\b",
    country="GB"
),
    ],
    "BANK_CARD": [
        RegexRule(
            pattern=r"(?<!\d)[0-9](?:[ -]*[0-9]){12,18}(?!\d)"
        )
    ],
    "IP_ADDRESS": [
        RegexRule(
            pattern=r"(?<![\d.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\d|\.\d)"
        )
    ],
    "BANK_ACCOUNT": [
        RegexRule(
            pattern=r"(?<!\d)[0-9](?:[ ]*[0-9]){19}(?!\d)",
            country="RU"
        ),
        RegexRule(
            pattern=r"(?i)\bBY[0-9]{2}(?:[ ]*[A-Z0-9]){24}\b",
            country="BY"
        ),
        RegexRule(
            pattern=r"(?i)\bKZ[0-9]{2}(?:[ ]*[A-Z0-9]){16}\b",
            country="KZ"
        ),
        RegexRule(
            pattern=r"(?i)\bGB[0-9]{2}(?:[ ]*[A-Z0-9]){18}\b",
            country="GB"
        ),
RegexRule(
    pattern=r"\b[0-9]{16}\b",
    country="KG"
),
RegexRule(
    pattern=r"\b[0-9]{12}(?:-?[0-9]{1,4})?\b",
    country="AM"
),
RegexRule(
    pattern=r"\b[0-9]{8}\b",
    country="GB"
),
RegexRule(
    pattern=r"\b[0-9]{4,17}\b",
    country="US"
)
    ],
    "BIRTH_DATE": [
        RegexRule(
            pattern=r"(?<!\d)[0-9]{1,2}[./-][0-9]{1,2}[./-][0-9]{4}(?!\d)"
        ),
        RegexRule(
            pattern=r"(?<!\d)[0-9]{4}-[0-9]{2}-[0-9]{2}(?!\d)"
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
def validate_pattern(pattern):
    if isinstance(pattern, str) and pattern.strip():
        try:
            re.compile(pattern)
            return True
        except re.error:
            return False
    return False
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
def norm_phone(phone: str, country=None): # нормализуем телефоны, чтобы у одинаковых (но записанных по-разному) телефонов был ОДИН якорь
    try:
        number = phonenumbers.parse(phone, country)
        phone=phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
        return phone
    except phonenumbers.NumberParseException:
        return phone
def normalize_value(entity_type: str, value: str, country=None):
    if entity_type == "PHONE":
        return norm_phone(value, country)
    if entity_type in {"INN", "SNILS", "BANK_ACCOUNT"}:
        return re.sub(r"[ -]", "", value).upper()
    if entity_type == "BANK_CARD":
        return re.sub(r"\D", "", value)
    if entity_type == "PASSPORT":
        return re.sub(r"[ -]", "", value).upper()
    if entity_type == "BIRTH_DATE":
        try:
            normalized = value.replace("/", ".").replace("-", ".")
            if len(normalized.split(".")[0]) == 4:
                parsed_date = datetime.strptime(normalized, "%Y.%m.%d")
            else:
                parsed_date = datetime.strptime(normalized, "%d.%m.%Y")
            return parsed_date.strftime("%Y-%m-%d")
        except ValueError:
            return value
    return value
# приведение записи телефона к общему виду
def calculate_control_digit(digits, weights):
    total = 0
    for i in range(len(weights)):
        total = total + digits[i] * weights[i]
    return total%11%10 #функция вычисляет контрольную цифру ИНН
 # приведение записи ИНН к общему виду
def validate_inn(inn: str, country=None):
    normalized = re.sub(r"[ -]", "", inn).upper()
    if country == "RU":
        if not re.fullmatch(r"(?:[0-9]{10}|[0-9]{12})", normalized):
            return False
        digits = []
        for i in range(len(normalized)):
            digits.append(int(normalized[i]))
        if len(digits) == 10:
            weights = [2, 4, 10, 3, 5, 9, 4, 6, 8]
            control = calculate_control_digit(digits, weights)
            return control == digits[9]
        weights1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
        weights2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
        control1 = calculate_control_digit(digits, weights1)
        control2 = calculate_control_digit(digits, weights2)
        return control1 == digits[10] and control2 == digits[11]
    elif country == "KZ":
        if not re.fullmatch(r"[0-9]{12}", normalized):
            return False
        digits = []
        for i in range(len(normalized)):
            digits.append(int(normalized[i]))
        weights1 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
        weights2 = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2]
        total = 0
        for i in range(len(weights1)):
            total = total + digits[i] * weights1[i]
        control = total % 11
        if control == 10:
            total = 0
            for i in range(len(weights2)):
                total = total + digits[i] * weights2[i]
            control = total % 11
        if control == 10:
            return False
        return control == digits[11]
    elif country == "BY":
        digits = []
        if re.fullmatch(r"[0-9]{9}", normalized):
            for i in range(len(normalized)):
                digits.append(int(normalized[i]))
        elif re.fullmatch(
                r"[ABCEHKM][ABCEHKMOPT][0-9]{7}",
                normalized
        ):
            first_values = {
                "A": 10, "B": 11, "C": 12,
                "E": 14, "H": 17, "K": 20, "M": 22
            }
            second_values = {
                "A": 0, "B": 1, "C": 2, "E": 3,
                "H": 4, "K": 5, "M": 6, "O": 7,
                "P": 8, "T": 9
            }
            digits.append(first_values[normalized[0]])
            digits.append(second_values[normalized[1]])
            for i in range(2, len(normalized)):
                digits.append(int(normalized[i]))
        else:
            return False
        weights = [29, 23, 19, 17, 13, 7, 5, 3]
        total = 0
        for i in range(len(weights)):
            total = total + digits[i] * weights[i]
        control = total % 11
        return control == digits[8]
    elif country == "GB":
        if not re.fullmatch(r"[0-9]{10}", normalized):
            return False
        digits = []
        for i in range(len(normalized)):
            digits.append(int(normalized[i]))
        weights = [6, 7, 8, 9, 10, 5, 4, 3, 2]
        total = 0
        for i in range(len(weights)):
            total = total + digits[i + 1] * weights[i]
        remainder = total % 11
        control_digits = [2, 1, 9, 8, 7, 6, 5, 4, 3, 2, 1]
        control = control_digits[remainder]
        return control == digits[0]
    elif country == "US":
        if not re.fullmatch(r"[0-9]{9}", normalized):
            return False
        if normalized[0] == "9":
            group = int(normalized[3:5])
            return (
                50 <= group <= 65
                or 70 <= group <= 88
                or 90 <= group <= 92
                or 94 <= group <= 99
            )
        area = int(normalized[:3])
        group = int(normalized[3:5])
        serial = int(normalized[5:])
        return (
            area != 0
            and area != 666
            and area < 900
            and group != 0
            and serial != 0
        )
    elif country == "AM":
        if not re.fullmatch(r"[0-9]{8}", normalized):
            return False
        return None
    elif country == "KG":
        if not re.fullmatch(r"[0-9]{14}", normalized):
            return False
        return None
    return None
def validate_snils(snils: str, country=None):
    normalized = re.sub(r"[ -]", "", snils).upper()
    if country == "RU":
        if not re.fullmatch(r"[0-9]{11}", normalized):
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
    elif country == "BY":
        if not re.fullmatch(
                r"[0-9]{7}[A-Z][0-9]{3}[A-Z]{2}[0-9]",
                normalized
        ):
            return False
        if not re.fullmatch(
                r"7[0-9]{6}A[0-9]{3}PB[0-9]",
                normalized
        ):
            return None
        alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        digits = []
        for i in range(len(normalized)):
            for j in range(len(alphabet)):
                if normalized[i] == alphabet[j]:
                    digits.append(j)
                    break
        weights = [7, 3, 1]
        total = 0
        for i in range(13):
            total = total + digits[i] * weights[i % 3]
        control = total % 10
        return control == digits[13]
    elif country == "AM":
        if not re.fullmatch(r"[0-9]{10}", normalized):
            return False
        digits = []
        for i in range(len(normalized)):
            digits.append(int(normalized[i]))
        weights1 = [1, 2, 3, 4, 5, 6, 7, 8, 9]
        weights2 = [3, 4, 5, 6, 7, 8, 9, 10, 11]
        total = 0
        for i in range(len(weights1)):
            total = total + digits[i] * weights1[i]
        control = total % 11
        if control == 10:
            total = 0
            for i in range(len(weights2)):
                total = total + digits[i] * weights2[i]
            control = total % 11
        if control == 10:
            control = 0
        return control == digits[9]
    elif country == "GB":
        if not re.fullmatch(r"[A-Z]{2}[0-9]{6}[A-D]", normalized):
            return False
        invalid_letters = ["D", "F", "I", "Q", "U", "V"]
        if normalized[0] in invalid_letters:
            return False
        if normalized[1] in invalid_letters:
            return False
        if normalized[1] == "O":
            return False
        invalid_prefixes = [
            "BG", "GB", "KN", "NK", "NT", "TN", "ZZ"
        ]
        if normalized[:2] in invalid_prefixes:
            return False
        return True
    return None
def validate_passport_context(text, start, end): # паспорт ищем по контексту, тк контрольной суммы/ четких правил нет
    context = get_context(text, start, end)
    left_context = get_context(
        text, start, end, left_only=True
    )
    if not left_context.strip():
        line_start = text.rfind("\n", 0, start) + 1
        if line_start > 0 and not text[line_start:start].strip():
            previous_context = get_context(
                text,
                line_start - 1,
                line_start - 1,
                left_only=True
            ).strip()
            if previous_context.endswith((":", "№")):
                left_context = previous_context
    negative_keywords = [
        "технический паспорт",
        "паспорт изделия",
        "паспорт оборудования",
        "паспорт качества",
        "паспорт продукции",
        "technical passport",
        "product passport",
        "equipment passport"
    ]
    for word in negative_keywords:
        pattern = (
                re.escape(word)
                + r"\s*(?:(?:номер|number|no\.?)\s*)?[:№#=-]?\s*$"
        )
        if re.search(pattern, left_context):
            return False
    keywords = ["паспорт", "серия паспорта", "номер паспорта",
    "загранпаспорт",
    "passport", "passport number", "passport no",
    "пашпарт", "нумар пашпарта",
    "төлқұжат",
    "паспорт номери",
    "անձնագիր", "անձնագրի համար"] # документы проверяются не только для России, поэтому еще иностранные слова
    for keyword in keywords:
        if keyword in context or keyword in left_context:
            return True
    return False
def validate_bank_account(account: str, country=None):
    normalized = re.sub(r"[ -]", "", account).upper()
    if country == "RU":
        if not re.fullmatch(r"[0-9]{20}", normalized):
            return False
        return None
    elif country == "BY":
        if not re.fullmatch(
                r"BY[0-9]{2}[A-Z0-9]{4}[0-9]{4}[A-Z0-9]{16}",
                normalized
        ):
            return False
    elif country == "KZ":
        if not re.fullmatch(
                r"KZ[0-9]{5}[A-Z0-9]{13}",
                normalized
        ):
            return False
    elif country == "KG":
        if not re.fullmatch(r"[0-9]{16}", normalized):
            return False
        control = int(normalized[:14]) % 97
        if control == 0:
            control = 97
        return control == int(normalized[14:])
    elif country == "GB":
        if re.fullmatch(r"[0-9]{8}", normalized):
            return None
        if not re.fullmatch(
                r"GB[0-9]{2}[A-Z]{4}[0-9]{14}",
                normalized
        ):
            return False
    elif country == "US":
        if not re.fullmatch(r"[0-9]{4,17}", normalized):
            return False
        return None
    elif country == "AM":
        if not re.fullmatch(r"[0-9]{12,16}", normalized):
            return False
        digits = []
        for i in range(12):
            digits.append(int(normalized[i]))
        total = 0
        for i in range(11):
            digit = digits[i]
            if i % 2 == 0:
                digit = digit * 2
                if digit > 9:
                    digit = digit - 9
            total = total + digit
        control = (10 - total % 10) % 10
        return control == digits[11]
    else:
        return None
    normalized = normalized[4:] + normalized[:4]
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    digits = ""
    for i in range(len(normalized)):
        for j in range(len(alphabet)):
            if normalized[i] == alphabet[j]:
                digits = digits + str(j)
                break
    return int(digits) % 97 == 1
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
    left_context = text[max(0, start - 50):start]
    pattern = (
        r"(?i)\b(?:"
        r"номер сч[её]та|"
        r"банковский сч[её]т|"
        r"расч[её]тный сч[её]т|"
        r"сч[её]т|"
        r"р/с|"
        r"bank account|"
        r"account number|"
        r"account"
        r")\s*[:№#=-]?\s*$"
    )
    return re.search(pattern, left_context) is not None
def validate_workplace_context(text, start, end):
    context = get_context(text, start, end)
    keywords = ["работаю", "работает", "работал",
                "работодатель", "устроился", "устроилась",
                "место работы", "сотрудник", "employer","works at",
"works for","work at","work for",
"employed by","place of work","employee of"]
    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_birth_place(text, start, end):
    context = get_context(text, start, end)
    keywords = ["родился", "родилась",
                "место рождения", "уроженец",
                "уроженка", "родом из", "born in",
"born at", "place of birth", "birthplace", "birth place"]
    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_birth_date(date,country=None):
    normalized = date.replace("/", ".").replace("-", ".")
    dateSpis=normalized.split(".")
    if len(dateSpis) != 3:
        return False
    try:
        if len(dateSpis[2] )==4:
            parsed_date = datetime.strptime(normalized, "%d.%m.%Y")
        elif len(dateSpis[0])==4 :
            parsed_date = datetime.strptime(normalized, "%Y.%m.%d")
        else:
            return False
        return parsed_date.date() <= datetime.now().date()
    except ValueError:
        return False
def validate_birth_date_context(text, start, end):
    context = get_context(text, start, end)
    keywords = ["дата рождения", "родился", "родилась",
                "года рождения", "д.р.", "день рождения", "date of birth","birth date","born on"]
    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_address_context(text, start, end):
    context = get_context(text, start, end)

    keywords = ["живу", "проживаю", "проживает",
                "место проживания", "адрес",
                "прописан", "прописана", "регистрация", "address",
"home address", "residential address", "lives in", "lives at",
"live in", "live at", "resides in", "resides at"]

    for keyword in keywords:
        if keyword in context:
            return True
    return False
def validate_invalid_context(text, start, end, entity_type):
    context = get_context(text, start, end)
    if entity_type == "BIRTH_DATE":
        return validate_birth_date_context(text, start, end)
    keywords = {"INN":["инн", "иин", "унп", "унн",
    "идентификационный номер",
    "налоговый номер",
    "номер налогоплательщика",
    "персональный идентификационный номер",
    "персональный номер",
    "пин",
    "tin", "itin", "iin", "unp",
    "ssn", "utr",
    "tax identification number",
    "taxpayer identification number",
    "social security number",
    "unique taxpayer reference",
    "personal identification number",],
    "SNILS": [ "снилс",
    "страховой номер",
    "страховое свидетельство",
    "личный номер",
    "идентификационный номер",
    "нзоу",
    "инпу",
    "номер общественных услуг",
    "public services number",
    "social security number",
    "national insurance number",
    "nino"], "BANK_CARD": ["номер карты", "банковская карта"], "PHONE": ["телефон", "номер телефона", "мобильный", "phone", "тел."],
    "IP_ADDRESS": ["ip", "ip-адрес", "айпи"],
    "BIRTH_DATE": ["дата рождения", "родился", "родилась",
                   "года рождения", "д.р.", "день рождения","date of birth","birth date","born on"],
                "BANK_ACCOUNT": [
                    "счёт",
                    "счет",
                    "номер счёта",
                    "номер счета",
                    "расчетный счет",
                    "расчётный счёт",
                    "р/с",
                    "account",
                    "account number",
                    "bank account",
                    "iban"
                ]
                }
    for keyword in keywords.get(entity_type, []):
        if entity_type == "INN":
            if re.search(r"\b" + keyword + r"\b", context):
                return True
        else:
            if keyword in context:
                return True
    return False
COUNTRY_KEYWORDS = {
    "RU": ["россия", "россии", "российский", "russia"],
    "KZ": ["казахстан", "казахстана", "kazakhstan", "иин"],
    "BY": ["беларусь", "беларуси", "belarus", "унп"],
    "AM": ["армения", "армении", "armenia"],
    "KG": ["кыргызстан", "кыргызстана", "киргизия",
           "киргизии", "kyrgyzstan"],
    "US": ["сша", "usa", "united states", "ssn", "itin"],
    "GB": ["великобритания", "великобритании",
           "англия", "англии", "uk", "utr", "nino"]
}
def detect_country_context(text, start, end):
    context = get_context(text, start, end)
    countries = set()
    for country, keywords in COUNTRY_KEYWORDS.items():
        for keyword in keywords:
            pattern = r"\b" + re.escape(keyword) + r"\b"
            if re.search(pattern, context):
                countries.add(country)
                break
    if len(countries) == 1:
        return next(iter(countries))
    return None
def filter_ner_entities(entities):
    person_stopwords = {
        "passport",
        "phone",
        "email",
        "name",
        "address",
        "паспорт",
        "телефон",
        "адрес",
        "фио", "имя", "номер"
    }

    result = []

    for entity in entities:
        if (entity.entity_type == "PERSON"
                and entity.value.strip().casefold() in person_stopwords):
            continue

        result.append(entity)

    return result
VALIDATORS = {
    "PHONE": validate_phone,
    "INN": validate_inn,
    "SNILS": validate_snils,
    "BANK_CARD": validate_bank_card,
    "IP_ADDRESS": validate_ip,
    "BIRTH_DATE": validate_birth_date,
    "BANK_ACCOUNT": validate_bank_account
}
CONTEXT_VALIDATORS = {"PASSPORT": validate_passport_context,
    "BIRTH_DATE": validate_birth_date_context}
def get_context(text, start, end, left_only=False):
    context_start = max(0, start - 50)
    context_end = min(len(text), end + 50)
    left_context = text[context_start:start]
    right_context = text[end:context_end]
    boundary_pattern = r"[!?;\n]|\.(?=\s+[А-ЯЁA-Z])"
    left_boundary = 0
    for match in re.finditer(boundary_pattern, left_context):
        left_boundary = match.end()
    left_context = left_context[left_boundary:]
    match = re.search(boundary_pattern, right_context)
    if match:
        right_context = right_context[:match.start()]
    if left_only:
        return left_context.lower()
    context = left_context + " " + right_context
    return context.lower()
def detect_regex(text: str, patterns):
    entities = []
    for entity_type, rules in patterns.items():
        for rule in rules:
            if not rule.active:
                continue
            for match in re.finditer(rule.pattern, text):
                value = match.group()
                validation_status = "UNKNOWN"
                if entity_type == "BANK_ACCOUNT" and rule.country == "US":
                    if not validate_bank_context(
                            text, match.start(), match.end()
                    ):
                        continue
                if entity_type in VALIDATORS:
                    validation_result = VALIDATORS[entity_type](value, rule.country)
                    if validation_result is True:
                        validation_status = "VALID"
                    elif validation_result is False:
                        validation_status = "INVALID"
                    else:
                        validation_status = "UNKNOWN"
                    if validation_status in {"INVALID", "UNKNOWN"}:
                        if not validate_invalid_context(
                                text, match.start(), match.end(), entity_type):
                            continue
                if entity_type in CONTEXT_VALIDATORS:
                    if not CONTEXT_VALIDATORS[entity_type](text, match.start(), match.end()):
                        continue
                country = rule.country

                if entity_type == "PHONE" and country is None:
                    try:
                        number = phonenumbers.parse(value, None)

                        country = phonenumbers.region_code_for_number(number)

                    except phonenumbers.NumberParseException:
                        pass

                entity = PIIEntity(
                    entity_type=entity_type,
                    value=value,
                    start=match.start(),
                    end=match.end(),
                    source="REGEX",
                    validation_status=validation_status,
                    country=country
                )
                entities.append(entity)
    return entities
@lru_cache(maxsize=1)
def get_english_nlp():
    import spacy
    try:
        return spacy.load("en_core_web_sm")
    except OSError as exc:
        raise RuntimeError(
            "Английская NER модель не обнаружена"
        ) from exc
def detect_ner(text: str, check_lines=True):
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
    if check_lines:
        if re.search(r"[A-Za-z]", text) and re.search(r"[А-Яа-яЁё]", text):
            for match in re.finditer(r"[^\r\n]+", text):
                line = match.group()
                if re.search(r"[А-Яа-яЁё]", line):
                    found = detect_ner(line, False)
                    for entity in found:
                        entity.start += match.start()
                        entity.end += match.start()
                        entities.append(entity)
    return entities
def get_english_field_type(text, start):
    line_start = text.rfind("\n", 0, start) + 1
    prefix = text[line_start:start]
    match = re.fullmatch(
        r"\s*(home address|residential address|address|"
        r"place of birth|birthplace|employer|full name)"
        r"\s*:\s*",
        prefix,
        flags=re.IGNORECASE
    )
    if match is None:
        return None
    fields = {
        "home address": "ADDRESS",
        "residential address": "ADDRESS",
        "address": "ADDRESS",
        "place of birth": "BIRTH_PLACE",
        "birthplace": "BIRTH_PLACE",
        "employer": "WORKPLACE",
        "full name": "PERSON"
    }
    return fields[match.group(1).lower()]
def detect_ner_en(text: str):
    entities = []
    if not re.search(r"[A-Za-z]", text):
        return entities
    nlp = get_english_nlp()
    doc = nlp(text)
    for match in doc.ents:
        if match.label_ not in {
            "PERSON", "ORG", "GPE", "LOC", "FAC"
        }:
            continue
        start = match.start_char
        end = match.end_char
        if not re.search(r"[A-Za-z]", text[start:end]):
            continue
        entity_type = get_english_field_type(text, start)
        if entity_type is None:
            if match.label_ == "PERSON":
                entity_type = "PERSON"
            elif match.label_ == "ORG":
                if validate_workplace_context(text, start, end):
                    entity_type = "WORKPLACE"
            elif match.label_ in {"GPE", "LOC", "FAC"}:
                if validate_birth_place(text, start, end):
                    entity_type = "BIRTH_PLACE"
                elif validate_address_context(text, start, end):
                    entity_type = "ADDRESS"
        if entity_type is not None:
            entity = PIIEntity(
                entity_type=entity_type,
                value=text[start:end],
                start=start,
                end=end,
                source="NER_EN"
            )
            entities.append(entity)
    return entities
def find_repeat_pers(text, entities):
    repeats=[]
    processed_values = set()
    for entity in entities:
        if entity.entity_type != "PERSON":
            continue
        if "\n" in entity.value or "\r" in entity.value:
            continue
        if entity.value in processed_values:
            continue
        processed_values.add(entity.value)
        escaped_value = re.escape(entity.value)
        pattern = r"(?<!\w)" + escaped_value + r"(?!\w)"
        for match in re.finditer(pattern, text):
            repeat = PIIEntity(
                entity_type="PERSON",
                value=match.group(),
                start=match.start(),
                end=match.end(),
                source="NER_REPEAT"
            )
            repeats.append(repeat)
    return repeats

# возникали ситуации, когда код документа схож, но из-за отсутстивя проверки по контексту во время объединения сущностей присваивался не тот ключ. Эта ф-я помогает сделатб проверку по контексту решающей
def get_entity_priority(text, entity):
    priority = VALIDATION_PRIORITY.get(
        entity.validation_status, 0
    )
    if entity.entity_type in CONTEXT_VALIDATORS:
        if CONTEXT_VALIDATORS[entity.entity_type](
                text, entity.start, entity.end
        ):
            priority = 5
    if validate_invalid_context(
            text, entity.start, entity.end,
            entity.entity_type
    ):
        priority = 5
    if entity.entity_type in {
        "INN", "SNILS", "PASSPORT", "BANK_ACCOUNT"
    }:
        country = detect_country_context(
            text, entity.start, entity.end
        )
        if country is not None and country == entity.country:
            priority += 10
    return priority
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
        if entity.end == previous.end and entity.start == previous.start:
            entity_priority = get_entity_priority(text, entity)
            previous_priority = get_entity_priority(text, previous)
            if entity_priority > previous_priority:
                result[-1] = entity
            elif entity_priority == previous_priority:
                if (VALIDATION_PRIORITY.get(entity.validation_status, 0) >
                        VALIDATION_PRIORITY.get(previous.validation_status, 0)):
                    result[-1] = entity
            continue
        if entity.end <= previous.end:
            continue
        if get_entity_priority(text, entity) > get_entity_priority(text, previous):
            previous.entity_type = entity.entity_type
            previous.country = entity.country
        previous.end = entity.end
        previous.value = text[previous.start:previous.end]
        previous.source = "MERGED"
        previous.validation_status = "UNKNOWN"
    return result
def mask_pii(text, entities):
    offset = 0
    counters = {}
    used_markers = {}
    mapping = {}
    masked_text = text
    masked_count = 0
    masked_entities = []
    for entity in entities:
        entity_type = entity.entity_type
        normalized = normalize_value(
            entity_type, entity.value, entity.country
        )
        if entity_type in {"INN", "SNILS", "PASSPORT", "BANK_ACCOUNT"}:
            key = (entity_type, entity.country, normalized)
        else:
            key = (entity_type, normalized)
        if key in used_markers:
            marker = used_markers[key]
        else:
            if entity_type not in counters:
                counters[entity_type] = 1
            else:
                counters[entity_type] += 1
            marker = f"[{entity_type}_{counters[entity_type]}]"
            while marker in text:
                counters[entity_type] += 1
                marker = f"[{entity_type}_{counters[entity_type]}]"
            used_markers[key] = marker
            mapping[marker] = entity.value
        masked_entity = MaskEntity(
                entity=entity,
                marker=marker )
        masked_entities.append(masked_entity)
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
        masked_count=masked_count,
        masked_entities=masked_entities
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
        if (settings.get(entity.entity_type, True)
                and settings.get(
                    (entity.entity_type, entity.country), True
                )):
            result.append(entity)
    return result
def masking(text, settings,patterns, ner_settings):
    regex_entities = detect_regex(text,patterns)
    ner_categories = {
        "PERSON", "WORKPLACE", "BIRTH_PLACE", "ADDRESS"
    }
    ner_entities = []
    if any(
            settings.get(category, True)
            and ner_settings.get(category, True)
            for category in ner_categories
    ):
        ner_entities = detect_ner(text)
        ner_entities.extend(detect_ner_en(text))
    for entity in ner_entities:
        cleaned_value = entity.value.rstrip(".,;:!?")

        if cleaned_value and cleaned_value != entity.value:
            entity.end -= len(entity.value) - len(cleaned_value)
            entity.value = cleaned_value
    ner_entities = filter_ner_entities(ner_entities)
    repeated_persons = find_repeat_pers(text, ner_entities)
    ner_entities.extend(repeated_persons)
    regex_entities = filter_entities(regex_entities, settings)
    ner_entities = filter_entities(ner_entities, settings)
    ner_entities = filter_entities(ner_entities, ner_settings)
    entities = edin_entities(text, regex_entities, ner_entities)
    return mask_pii(text, entities)

