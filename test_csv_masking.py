from file_masking import FileMasking
from masking import PATTERNS
from io import StringIO
import csv

text = (
    "ФИО,Email,Телефон,Сумма,Статус\n"
    "Иванов Иван Иванович,test@example.com,+7 900 000-00-00,5000,Активный\n"
    "Петров Пётр Петрович,user@example.com,+7 900 000-00-01,8000,Новый\n"
    "Иванов Иван Иванович,test@example.com,,3000,Активный\n"
)

file_bytes = text.encode("utf-8")

processed = FileMasking.process_csv(
    file_bytes,
    {},
    PATTERNS,
    {}
)

if processed is None:
    print("Ошибка обработки CSV")

else:
    masked_bytes, result = processed

    print("Исходный CSV:")
    print(text)

    print("Замаскированный CSV:")
    print(masked_bytes.decode("utf-8"))

    print("Словарь маркеров:")
    print(result.mapping)

    print("\nКоличество замен:")
    print(result.masked_count)

    print("\nПроверка структуры CSV:")

    original_rows = list(csv.reader(StringIO(text)))

    masked_rows = list(
        csv.reader(
            StringIO(masked_bytes.decode("utf-8"))
        )
    )

    print(
        "Количество строк:",
        len(original_rows) == len(masked_rows)
    )

    print(
        "Количество столбцов:",
        [len(row) for row in original_rows]
        == [len(row) for row in masked_rows]
    )

    print(
        "Пустая ячейка сохранена:",
        masked_rows[3][2] == ""
    )
    print("\nРезультат напрямую из masking.py:")
    print(result.masked_text)

    print("\nНайденные сущности:")
    for ent in result.masked_entities:
        print(
            repr(ent.entity.value),
            ent.entity.start,
            ent.entity.end,
            ent.marker
        )
    with open("test_masked.csv", "wb") as file:
        file.write(masked_bytes)

    print("\nТест завершён")