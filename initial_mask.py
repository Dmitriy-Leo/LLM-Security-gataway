from masking import PATTERNS
from database import create_security_rule
def init_masking_rules():
    for category, rules in PATTERNS.items():
        for i in range(len(rules)):
            rule = rules[i]
            name = "masking_regex_" + category + "_" + str(i + 1)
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
if __name__ == "__main__":
    init_masking_rules()