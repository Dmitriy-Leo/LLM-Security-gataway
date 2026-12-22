from copy import deepcopy
from masking import masking, restore_pii, PATTERNS

passed = 0
total = 0


def run_test(name, test):
    global passed, total

    total += 1
    print(f"\n{'=' * 50}")
    print(name)

    try:
        test()
        print("PASS")
        passed += 1

    except Exception as e:
        print("FAIL:", e)


def process(text, settings=None, patterns=None, ner_settings=None):
    return masking(
        text,
        settings if settings is not None else {},
        patterns if patterns is not None else PATTERNS,
        ner_settings if ner_settings is not None else {}
    )


def test_all_categories():
    data = {
        "PERSON": "Иванов Иван Иванович",
        "PHONE": "+7 912 345-67-89",
        "EMAIL": "user@example.com",
        "INN": "123456789047",
        "SNILS": "112-233-445 95",
        "PASSPORT": "4508 123456",
        "BANK_CARD": "4111 1111 1111 1111",
        "BANK_ACCOUNT": "40702810900000012345",
        "IP_ADDRESS": "192.168.1.1",
        "BIRTH_DATE": "15.06.2003",
        "ADDRESS": "Москва, ул. Ленина, д. 15",
        "WORKPLACE": "ООО Ромашка",
        "BIRTH_PLACE": "Волгоград"
    }

    text = (
        "ФИО: Иванов Иван Иванович.\n"
        "Телефон: +7 912 345-67-89.\n"
        "Электронная почта: user@example.com.\n"
        "ИНН: 123456789047.\n"
        "СНИЛС: 112-233-445 95.\n"
        "Паспорт: 4508 123456.\n"
        "Банковская карта: 4111 1111 1111 1111.\n"
        "Расчётный счет: 40702810900000012345.\n"
        "IP-адрес: 192.168.1.1.\n"
        "Дата рождения: 15.06.2003.\n"
        "Адрес: г. Москва, ул. Ленина, д. 15.\n"
        "Работает в компании ООО Ромашка.\n"
        "Место рождения: город Волгоград."
    )

    result = process(text)
    for item in result.masked_entities:
        if item.entity.entity_type == "WORKPLACE":
            print("Значение:", repr(item.entity.value))
            print("Начало:", item.entity.start)
            print("Конец:", item.entity.end)
            print("Источник:", item.entity.source)
    print(result.masked_text)

    actual = {
        item.entity.entity_type: item.entity.value
        for item in result.masked_entities
    }

    for category, value in data.items():
        assert actual.get(category) == value, (
            f"Некорректная сущность: {category}"
        )
        assert value not in result.masked_text, (
            f"Данные остались открытыми: {category}"
        )

    assert result.masked_count == 13
    assert restore_pii(result.masked_text, result.mapping) == text


def test_international():
    examples = [
        ("Телефон Казахстана: +7 701 123-45-67.", "PHONE"),
        ("Телефон Беларуси: +375 29 123-45-67.", "PHONE"),
        ("Телефон Армении: +374 91 123456.", "PHONE"),
        ("Телефон Кыргызстана: +996 555 123456.", "PHONE"),
        ("Телефон США: +1 202 555 0123.", "PHONE"),
        ("Телефон Великобритании: +44 7700 900123.", "PHONE"),
        ("ИИН Казахстана: 900101300123.", "INN"),
        ("УНП Беларуси: 123456789.", "INN"),
        ("ИНН Армении: 12345678.", "INN"),
        ("ПИН Кыргызстана: 12345678901234.", "INN"),
        ("SSN: 123-45-6789.", "INN"),
        ("UTR: 1234567890.", "INN"),
        ("Паспорт Казахстана: N12345678.", "PASSPORT"),
        ("Passport USA: 123456789.", "PASSPORT"),
        ("Passport UK: 987654321.", "PASSPORT")
    ]

    for text, category in examples:
        result = process(text)
        print(result.masked_text)

        assert f"[{category}_1]" in result.masked_text, text
        assert restore_pii(result.masked_text, result.mapping) == text


def test_inn():
    text = (
        "ИНН организации: 1234567894.\n"
        "ИНН физического лица: 123456789047."
    )

    result = process(text)

    print(result.masked_text)

    assert result.masked_text == (
        "ИНН организации: [INN_1].\n"
        "ИНН физического лица: [INN_2]."
    )

    assert restore_pii(result.masked_text, result.mapping) == text


def test_negative_context():
    text = (
        "Паспорт изделия: 4508 123456, "
        "паспорт гражданина: 4510 654321."
    )

    result = process(text)

    print(result.masked_text)

    assert result.masked_text == (
        "Паспорт изделия: 4508 123456, "
        "паспорт гражданина: [PASSPORT_1]."
    )


def test_passport_newline():
    text = "Паспорт:\n4508 123456."

    result = process(text)

    print(result.masked_text)

    assert result.masked_text == "Паспорт:\n[PASSPORT_1]."
    assert restore_pii(result.masked_text, result.mapping) == text


def test_repeated_entities():
    text = (
        "Почта: user@example.com.\n"
        "Почта: user@example.com."
    )

    result = process(text)

    print(result.masked_text)

    assert result.masked_text.count("[EMAIL_1]") == 2
    assert len(result.mapping) == 1
    assert result.masked_count == 2
    assert restore_pii(result.masked_text, result.mapping) == text


def test_phone_normalization():
    text = (
        "Телефон: +7 912 345-67-89.\n"
        "Телефон: 8 (912) 345-67-89."
    )

    result = process(text)

    print(result.masked_text)

    assert result.masked_text.count("[PHONE_1]") == 2
    assert len(result.mapping) == 1

    assert restore_pii(result.masked_text, result.mapping) == (
        "Телефон: +7 912 345-67-89.\n"
        "Телефон: +7 912 345-67-89."
    )


def test_birth_date_normalization():
    text = (
        "Дата рождения: 15.06.2003.\n"
        "Date of birth: 2003-06-15."
    )

    result = process(text)

    print(result.masked_text)

    assert result.masked_text.count("[BIRTH_DATE_1]") == 2
    assert len(result.mapping) == 1

    assert restore_pii(result.masked_text, result.mapping) == (
        "Дата рождения: 15.06.2003.\n"
        "Date of birth: 15.06.2003."
    )


def test_english():
    text = (
        "Full name: John Smith.\n"
        "Employer: Microsoft.\n"
        "Place of birth: London.\n"
        "Date of birth: 2003-06-15."
    )

    result = process(text)

    print(result.masked_text)

    for category in [
        "PERSON", "WORKPLACE", "BIRTH_PLACE", "BIRTH_DATE"
    ]:
        assert f"[{category}_1]" in result.masked_text

    assert restore_pii(result.masked_text, result.mapping) == text


def test_mixed_text():
    text = (
        "ФИО: Иванов Иван Иванович.\n"
        "Full name: John Smith.\n"
        "Место рождения: Москва.\n"
        "Email: user@example.com."
    )

    result = process(text)

    print(result.masked_text)

    assert "[PERSON_1]" in result.masked_text
    assert "[PERSON_2]" in result.masked_text
    assert "[BIRTH_PLACE_1]" in result.masked_text
    assert "[EMAIL_1]" in result.masked_text

    assert restore_pii(result.masked_text, result.mapping) == text


def test_disabled_category():
    text = "Почта: user@example.com. Телефон: +7 912 345-67-89."

    result = process(text, settings={"EMAIL": False})

    print(result.masked_text)

    assert "user@example.com" in result.masked_text
    assert "[PHONE_1]" in result.masked_text
    assert "[EMAIL_" not in result.masked_text


def test_disabled_rule():
    patterns = deepcopy(PATTERNS)

    for rule in patterns["EMAIL"]:
        rule.active = False

    text = "Почта: user@example.com."
    result = process(text, patterns=patterns)

    assert result.masked_text == text
    assert result.masked_count == 0


def test_false_positives():
    text = (
        "Дата доставки: 20.06.2026.\n"
        "Количество товаров: 150.\n"
        "Номер версии: 2.5.1.\n"
        "Стоимость: 2500 рублей."
    )

    result = process(text)

    print(result.masked_text)

    assert result.masked_text == text
    assert result.masked_count == 0


def test_existing_markers():
    text = "Маркер [EMAIL_1]. Почта: user@example.com."

    result = process(text)

    print(result.masked_text)

    assert "[EMAIL_2]" in result.masked_text
    assert restore_pii(result.masked_text, result.mapping) == text


def test_empty():
    result = process("")

    assert result.masked_text == ""
    assert result.mapping == {}
    assert result.masked_count == 0


run_test("1. Все 13 категорий", test_all_categories)
run_test("2. Международные документы", test_international)
run_test("3. Российский ИНН", test_inn)
run_test("4. Отрицательный контекст", test_negative_context)
run_test("5. Перенос паспорта", test_passport_newline)
run_test("6. Повторяющиеся сущности", test_repeated_entities)
run_test("7. Нормализация телефонов", test_phone_normalization)
run_test("8. Нормализация дат", test_birth_date_normalization)
run_test("9. Английский язык", test_english)
run_test("10. Смешанный текст", test_mixed_text)
run_test("11. Отключение категории", test_disabled_category)
run_test("12. Отключение правила", test_disabled_rule)
run_test("13. Ложные срабатывания", test_false_positives)
run_test("14. Существующие маркеры", test_existing_markers)
run_test("15. Пустой текст", test_empty)

print("\n" + "=" * 50)
print(f"Пройдено тестов: {passed}/{total}")