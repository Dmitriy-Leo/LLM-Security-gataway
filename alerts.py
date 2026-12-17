#from database import save_security_event
from security import ALLOWED_DIRECTIONS
ALLOWED_DECISIONS=[
    "ALLOW",
    "BLOCK",
    "WARN"
]
def create_alert(scan_result, request_id):
    if not isinstance(scan_result, dict):
        return None
    if not isinstance(request_id, int) or isinstance(request_id, bool):
        return None

    required_fields = [
        "decision",
        "direction",
        "findings"
    ]
    for field in required_fields:
        if field not in scan_result:
            return None

    if scan_result["decision"] not in ALLOWED_DECISIONS:
        return None
    if scan_result["direction"] not in ALLOWED_DIRECTIONS:
        return None

    if not isinstance(scan_result["findings"], list):
        return None

    events=[]
    for finding in scan_result["findings"]:
        if not isinstance(finding, dict):
            return None
        required_finding_fields = [
            "rule_name",
            "category",
            "severity",
            "action",
        ]
        for field in required_finding_fields:
            if field not in finding:
                return None

        event={
            "request_id": request_id,
            "decision": scan_result["decision"],
            "direction": scan_result["direction"],
            "rule_name": finding["rule_name"],
            "category": finding["category"],
            "severity": finding["severity"],
            "action": finding["action"],
        }
        events.append(event)
    return events

test_result={
"decision":"BLOCK",
"direction":"response",
"findings":[
    {
        "rule_id":1,
        "rule_name":"Обнаружение пароля",
        "category":"PASSWORD",
        "severity":"INFO",
        "action":"BLOCK"
    }
]
}
print(create_alert(test_result, 1))