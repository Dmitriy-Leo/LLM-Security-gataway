from masking import PATTERNS
from database import create_security_rule, create_masking_setting, init_db, get_masking_settings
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
    for category, rules in PATTERNS.items():

        create_masking_setting(
            category,
            enabled=True
        )
        settings = get_masking_settings(category=category)
        default_enabled = next(
            (
                setting.enabled
                for setting in settings
                if setting.country is None
            ),
            True
        )
        countries = {
            rule.country
            for rule in rules
            if rule.country is not None
        }
        for country in sorted(countries):
            create_masking_setting(
                category,
                enabled=default_enabled,
                country=country
            )
    for category in ["PERSON", "WORKPLACE", "BIRTH_PLACE"]:
        create_masking_setting(
            category,
            enabled=True
        )
if __name__ == "__main__":
    init_db()
    init_masking_rules()
    init_masking_settings()