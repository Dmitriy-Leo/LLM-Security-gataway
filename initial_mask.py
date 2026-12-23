from masking import PATTERNS
from database import create_security_rule, create_masking_setting, init_db
def init_masking_rules():
    for category, rules in PATTERNS.items():
            for i, rule in enumerate(rules, start=1):
                name = f"masking_regex_{category}_{i}"
            parameters = {
                "type": "masking_regex",
                "category": category,
                "pattern": rule.pattern,
                "country": rule.country
            }
            create_security_rule(
                name=name,
                description="Маскирование " + category,
                enabled=rule.active,
                parameters=parameters
            )

def init_masking_settings():
    categories = list(PATTERNS.keys())
    categories.append("PERSON")
    categories.append("WORKPLACE")
    categories.append("BIRTH_PLACE")
    for category in categories:
        create_masking_setting(category, enabled=True)
if __name__ == "__main__":
    init_db()
    init_masking_rules()
    init_masking_settings()