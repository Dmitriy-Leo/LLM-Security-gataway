from openpyxl import Workbook
from io import BytesIO
from excel_masking import ExcelMasking
from masking import PATTERNS
import os

workbook = Workbook()
sheet = workbook.active

sheet["A1"] = "ФИО: Иванов Иван Иванович"
sheet["A2"] = "Телефон: +7 900 000-00-00"
sheet["A3"] = "Email: test@example.com"
sheet["A4"] = "Паспорт: 4508 123456"
sheet["A5"] = "Дата рождения: 15.06.2003"
sheet["A6"] = "Статус: Активный"
sheet["B6"] = 5000

with BytesIO() as buffer:
    workbook.save(buffer)
    file_bytes = buffer.getvalue()

workbook.close()

processed = ExcelMasking.process_excel(
    file_bytes,
    {},
    PATTERNS,
    {}
)

if processed is None:
    print("Ошибка обработки Excel")

else:
    masked_excel, result = processed

    print("Замаскированный текст:")
    print(result.masked_text)

    print("\nСловарь маркеров:")
    print(result.mapping)

    print("\nКоличество замен:")
    print(result.masked_count)

    with open("test_masked.xlsx", "wb") as file:
        file.write(masked_excel)

    os.startfile("test_masked.xlsx")

    print("\nТест завершён")