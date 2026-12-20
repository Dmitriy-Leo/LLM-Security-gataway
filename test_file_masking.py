import os
import csv
import pymupdf

from io import BytesIO, StringIO
from pathlib import Path
from datetime import datetime
from docx import Document
from openpyxl import Workbook
from PIL import Image, ImageDraw, ImageFont

from file_masking import FileMasking
from file_parser import FileParser
from masking import PATTERNS


LINES = [
    "ФИО: Иванов Иван Иванович.",
    "Телефон: +7 900 000-00-00",
    "Email: test@example.com",
    "Статус: Активный"
]

EXPECTED_VALUES = [
    "Иванов Иван Иванович",
    "+7 900 000-00-00",
    "test@example.com"
]


# Создание TXT
def create_txt():
    return "\n".join(LINES).encode("utf-8")


# Создание CSV
def create_csv():
    with StringIO(newline="") as output:
        writer = csv.writer(output)

        for line in LINES:
            writer.writerow([line])

        return output.getvalue().encode("utf-8")


# Создание XLSX
def create_excel():
    workbook = Workbook()

    try:
        sheet = workbook.active

        for index, line in enumerate(LINES, start=1):
            sheet.cell(row=index, column=1, value=line)

        with BytesIO() as output:
            workbook.save(output)
            return output.getvalue()

    finally:
        workbook.close()


# Создание DOCX
def create_word():
    document = Document()

    for line in LINES:
        document.add_paragraph(line)

    with BytesIO() as output:
        document.save(output)
        return output.getvalue()


# Создание изображения
def create_image(image_format):
    image = Image.new("RGB", (1200, 420), "white")
    draw = ImageDraw.Draw(image)

    font = ImageFont.truetype("arial.ttf", size=40)

    for index, line in enumerate(LINES):
        draw.text(
            (30, 30 + index * 80),
            line,
            fill="black",
            font=font
        )

    with BytesIO() as output:
        image.save(output, format=image_format)
        return output.getvalue()


# Создание PDF
def create_pdf():
    with pymupdf.open() as document:
        page = document.new_page()

        for index, line in enumerate(LINES):
            page.insert_text(
                (50, 80 + index * 45),
                line,
                fontsize=22,
                fontname="ArialTest",
                fontfile=r"C:\Windows\Fonts\arial.ttf"
            )

        return document.tobytes()


# Проверка одного формата
def test_file(
        filename,
        file_bytes,
        expected_extension,
        expected_mime,
        folder
):
    print("\n" + "=" * 50)
    print("Тестируем:", filename)

    processed = FileMasking.process_file(
        filename,
        file_bytes,
        {},
        PATTERNS,
        {}
    )

    if processed is None:
        print("ОШИБКА: обработка вернула None")
        return False

    masked_bytes, result, output_filename, mime_type = processed

    print("\nЗамаскированный текст:")
    print(result.masked_text)

    print("\nСловарь маркеров:")
    print(result.mapping)

    print("\nКоличество замен:", result.masked_count)
    print("Выходное имя:", output_filename)
    print("MIME-тип:", mime_type)

    # Проверяем результат
    checks = {
        "Результат является bytes":
            isinstance(masked_bytes, bytes),

        "Файл не пустой":
            bool(masked_bytes),

        "Расширение правильное":
            Path(output_filename).suffix == expected_extension,

        "MIME-тип правильный":
            mime_type == expected_mime,

        "Количество замен равно трём":
            result.masked_count == 3,

        "Все ожидаемые ПДн найдены":
            all(
                value in result.mapping.values()
                for value in EXPECTED_VALUES
            ),

        "Исходные ПДн отсутствуют в masked_text":
            all(
                value not in result.masked_text
                for value in EXPECTED_VALUES
            )
    }

    # Дополнительно проверяем содержимое
    # самого замаскированного файла
    output_text = FileParser.parse(
        output_filename,
        masked_bytes
    )

    checks["Выходной файл успешно читается"] = (
        output_text is not None
    )

    if output_text is not None:
        checks["Исходные ПДн не обнаружены при повторном чтении"] = all(
            value not in output_text
            for value in EXPECTED_VALUES
        )

        checks["Обычный текст сохранён"] = (
            "Активный" in output_text
        )

    print("\nРезультаты проверок:")

    for name, passed in checks.items():
        print(f"{name}: {passed}")

    # Сохраняем обработанный файл
    output_path = folder / output_filename
    output_path.write_bytes(masked_bytes)

    print("\nФайл сохранён:", output_path)

    success = all(checks.values())

    if success:
        print("ТЕСТ ПРОЙДЕН")
    else:
        print("ТРЕБУЕТСЯ ПРОВЕРКА")

    return success


def run_tests():

    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    folder = Path("test_file_output") / timestamp
    folder.mkdir(parents=True, exist_ok=True)

    tests = [
        (
            "test.TXT",
            create_txt,
            ".txt",
            "text/plain"
        ),
        (
            "test.csv",
            create_csv,
            ".csv",
            "text/csv"
        ),
        (
            "test.xlsx",
            create_excel,
            ".xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        ),
        (
            "test.docx",
            create_word,
            ".docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        ),
        (
            "test.pdf",
            create_pdf,
            ".pdf",
            "application/pdf"
        ),
        (
            "image_png.png",
            lambda: create_image("PNG"),
            ".png",
            "image/png"
        ),
        (
            "image_jpg.jpg",
            lambda: create_image("JPEG"),
            ".png",
            "image/png"
        ),
        (
            "image_jpeg.jpeg",
            lambda: create_image("JPEG"),
            ".png",
            "image/png"
        )
    ]

    results = {}

    for filename, create_file, extension, mime in tests:

        try:
            file_bytes = create_file()

            results[filename] = test_file(
                filename,
                file_bytes,
                extension,
                mime,
                folder
            )

        except Exception as error:
            print("\nОшибка:", filename)
            print(type(error).__name__, error)

            results[filename] = False

    # Проверяем неподдерживаемый формат
    print("\nПроверка неподдерживаемого формата:")

    unsupported = FileMasking.process_file(
        "unknown.zip",
        b"test data",
        {},
        PATTERNS,
        {}
    )

    results["Неподдерживаемый формат"] = (
        unsupported is None
    )

    # Итоговая статистика
    print("\n" + "=" * 50)
    print("ИТОГОВЫЕ РЕЗУЛЬТАТЫ")
    print("=" * 50)

    for filename, success in results.items():
        status = "OK" if success else "FAIL"
        print(filename, ":", status)

    passed = sum(results.values())

    print("\nПройдено:", passed, "из", len(results))

    print("\nПапка с результатами:")
    print(folder.resolve())

    os.startfile(str(folder.resolve()))


if __name__ == "__main__":
    run_tests()