from file_masking import FileMasking
from masking import PATTERNS

text = (
    "Меня зовут Иванов Иван Иванович. "
    "Мой телефон: +7 900 000-00-00. "
    "Моя почта: test@example.com."
)

file_bytes = text.encode("utf-8")

processed = FileMasking.process_txt(
    file_bytes,
    {},
    PATTERNS,
    {}
)

if processed is None:
    print("Ошибка обработки TXT")
else:
    masked_bytes, result = processed

    print("Исходный текст:")
    print(text)

    print("\nЗамаскированный текст:")
    print(masked_bytes.decode("utf-8"))

    print("\nСловарь маркеров:")
    print(result.mapping)

    print("\nКоличество замен:")
    print(result.masked_count)

    print("\nПроверка соответствия текста и байтов:")
    print(masked_bytes.decode("utf-8") == result.masked_text)