from docx import Document
from io import BytesIO
from word_masking import WordMasking
from masking import PATTERNS
import os

# Создаём исходный тестовый документ
document = Document()

document.add_paragraph("Карточка клиента")
document.add_paragraph("ФИО: Иванов Иван Иванович.")
document.add_paragraph("Телефон: +7 900 000-00-00")
document.add_paragraph("Email: test@example.com")

# Создаём таблицу
table = document.add_table(rows=3, cols=2)
table.style = "Table Grid"

table.cell(0, 0).text = "ФИО"
table.cell(0, 1).text = "Сумма"

table.cell(1, 0).text = "Иванов Иван Иванович"
table.cell(1, 1).text = "5000"

table.cell(2, 0).text = "Петров Пётр Петрович"
table.cell(2, 1).text = "8000"

# Абзац после таблицы
document.add_paragraph("Статус: Активный")

# Преобразуем документ в байты
with BytesIO() as buffer:
    document.save(buffer)
    file_bytes = buffer.getvalue()

# Маскируем Word
processed = WordMasking.process_word(
    file_bytes,
    {},
    PATTERNS,
    {}
)

if processed is None:
    print("Ошибка обработки Word")

else:
    masked_word, result = processed

    print("Замаскированный текст:")
    print(result.masked_text)

    print("\nСловарь маркеров:")
    print(result.mapping)

    print("\nКоличество замен:")
    print(result.masked_count)

    with open("test_masked.docx", "wb") as file:
        file.write(masked_word)

    os.startfile("test_masked.docx")

    print("\nТест завершён")