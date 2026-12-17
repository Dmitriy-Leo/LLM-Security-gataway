import re
DEFAULT_RULES = [
    {
        "id":1,
        "name":"Обнаружение пороля",
        "pattern": r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S+",
        "category":"PASSWORD",
        "severity":"HIGH",
        "action":"BLOCK",
        "enabled":True
    },
    {
        "id":2,
        "name":"Обнаружение API-ключа",
        "pattern": r"(?i)\b(?:api_key|api-key)s*[:=]\s*\S+",
        "category":"API_SECRET",
        "severity":"HIGH",
        "action":"BLOCK",
        "enabled":True
    },
    {
        "id":3,
        "name":"Обнаружение токена",
        "pattern": r"(?i)\b(?:token|access_token)s*[:=]\s*\S+",
        "category":"API_SECRET",
        "severity":"HIGH",
        "action":"BLOCK",
        "enabled":True
    },
    {
        "id":4,
        "name":"Коммерческая информация",
        "pattern": r"\bINTERNAL_ONLY\b",
        "category":"INTERNAL",
        "severity":"HIGH",
        "action":"WARN",
        "enabled":True
    },
    {
        "id":5,
        "name":"Конфиденциальная информация",
        "pattern": r"\bCONFIDENTIAL_PRICE_LIST\b",
        "category":"COMMERCIAL",
        "severity":"HIGH",
        "action":"BLOCK",
        "enabled":True
    }
]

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
allowed_values={
    "category": ALLOWED_CATEGORIES,
    "severity": ALLOWED_SEVERITIES,
    "action": ALLOWED_ACTIONS
}
ALLOWED_DIRECTIONS = ["request",
                      "response"]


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
    ]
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
    ]
}

def convert_db_rule(db_rule):     #переделывает формат дб в  формат для функций
    return {
        "id": db_rule.id,
        "name": db_rule.name,
        "pattern": db_rule.parameters["pattern"],
        "category": db_rule.parameters["category"],
        "severity": db_rule.parameters["severity"],
        "action": db_rule.parameters["action"],
        "enabled": db_rule.enabled
    }


def validate_rule(rule):  #проверка на правильность написания правил
    if not isinstance(rule, dict): #защита от неправильной структуры правила
        return False

    if "id" in rule:
        if not isinstance(rule["id"], int) or isinstance(rule["id"], bool):
            return False

    required_fields=["name", "pattern", "category", "severity", "action", "enabled"] #проверка на наличие всех полей
    for field in required_fields:
        if field not in rule:
            return False

    if not isinstance(rule["enabled"], bool): #относится ли нужному типу
        return False
    string_fields=["name","pattern","category","severity","action"]
    for field in string_fields:
        if not isinstance(rule[field], str):
            return False

    for field, allowed_list in allowed_values.items(): #переданы ли допустимые значения
        if rule[field] not in allowed_list:
            return False

    pattern=rule["pattern"]
    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


def check_commercial_context(text):
    if not isinstance(text, str):
        return {
            "decision": "BLOCK",
            "category": "COMMERCIAL",
            "reason": "Invalid input type"
        }
    text_lower = text.lower()
    for language in CONFIDENTIALITY_MARKERS:
        confidentiality_found = any( marker in text_lower for marker in CONFIDENTIALITY_MARKERS[language] )
        commercial_found = any( marker in text_lower for marker in COMMERCIAL_CONTENT_MARKERS[language] )
        if confidentiality_found and commercial_found:
            return { "decision": "BLOCK",
                     "category": "COMMERCIAL",
                     "reason": "Confidential commercial information detected" }
    for language in CONFIDENTIALITY_MARKERS:
        confidentiality_found = any( marker in text_lower for marker in CONFIDENTIALITY_MARKERS[language] )
        commercial_found = any( marker in text_lower for marker in COMMERCIAL_CONTENT_MARKERS[language] )
        if confidentiality_found or commercial_found:
            return { "decision": "WARN",
                     "category": "COMMERCIAL",
                     "reason": "Possible commercial information detected" }
    return {
        "decision": "ALLOW",
        "category": "COMMERCIAL",
        "reason": None
    }


def scan_text(text,direction="request",rules=None): #сканирует пока только текст и возвращает результат: заблокировать или пропустить дальше
    if not isinstance(text, str):    #проверка на полученный тип данных
        return {
            "decision": "BLOCK",
            "blocked": True,
            "direction": direction,
            "findings": [],
            "error":"Неверный тип строки"
        }

    if direction not in ALLOWED_DIRECTIONS:   #проверка на направление "ответ/вопрос"
        return {
            "decision": "BLOCK",
            "blocked": True,
            "direction": direction,
            "findings": [],
            "error":"Неверное направление"
        }

    if rules is None:
        rules=DEFAULT_RULES

    findings = []       #поиск угроз
    for rule in rules:
        if not validate_rule(rule):
            continue
        if rule["enabled"] is False:
            continue
        pattern = rule["pattern"]
        match = re.search(pattern,text)
        if match:
            #print("Обнаружена ошибка!")
            finding = {
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "category": rule["category"],
                "severity": rule["severity"],
                "action": rule["action"],
            }
            findings.append(finding)

    commertial_result=check_commercial_context(text)
    if commertial_result["decision"] in ["BLOCK", "WARN"]:
        finding={
            "rule_name":"commercial_context",
            "category":"COMMERCIAL",
            "severity":"CRITICAL" if commertial_result["decision"]=="BLOCK" else "HIGH",
            "action": commertial_result["decision"],
        }
        findings.append(finding)
    decision = "ALLOW"             #определение решения
    for finding in findings:
        if finding["action"] == "BLOCK":
            decision = "BLOCK"
            break
        elif finding["action"] == "WARN":
            decision = "WARN"
            continue

    result = {
        "decision": decision,
        "blocked": decision == "BLOCK",
        "findings": findings,
        "direction": direction
    }
    return result

res=scan_text("password=qweryt548548", direction="response")
print(res)

res2=scan_text("Вот рекомендации по приготовлению бургеров", direction="response")
print(res2)

res3=scan_text("Это конфиденциальная рецептура нашего соуса", direction="response")
print(res3)
print(re.search(DEFAULT_RULES[0]["pattern"],"password=qweryt548548"))