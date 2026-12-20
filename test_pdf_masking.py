import os
import pymupdf
from pathlib import Path
from datetime import datetime
from pdf_masking import PDFMasking
from masking import PATTERNS


def fill_page(page, lines):
    for index, line in enumerate(lines):
        page.insert_text(
            (50, 80 + index * 45),
            line,
            fontsize=22,
            fontname="ArialTest",
            fontfile=r"C:\Windows\Fonts\arial.ttf"
        )


def create_test_pdf():
    with pymupdf.open() as document:

        # Первая страница — обычный текст
        page1 = document.new_page()

        fill_page(page1, [
            "ФИО: Иванов Иван Иванович.",
            "Телефон: +7 900 000-00-00",
            "Email: test@example.com",
            "Статус: Активный"
        ])

        # Вторая страница — имитация скана
        with pymupdf.open() as scan_document:
            scan_page = scan_document.new_page()

            fill_page(scan_page, [
                "ФИО: Петров Пётр Петрович.",
                "Телефон: +7 900 000-00-01",
                "Email: test@example.com",
                "Статус: Новый"
            ])

            pixmap = scan_page.get_pixmap(dpi=200)
            image_bytes = pixmap.tobytes("png")

        page2 = document.new_page()

        page2.insert_image(
            page2.rect,
            stream=image_bytes
        )

        return document.tobytes()


# Сохраняем страницы PDF в виде PNG
def save_pdf_pages(file_bytes, folder, prefix):

    with pymupdf.open(
        stream=file_bytes, filetype="pdf"
    ) as document:

        for page_index, page in enumerate(document):

            pixmap = page.get_pixmap(dpi=150)

            filename = folder / (
                f"{prefix}_page_{page_index + 1}.png"
            )

            pixmap.save(str(filename))

            print("Изображение сохранено:", filename)


def run_pdf_test():

    file_bytes = create_test_pdf()

    # Маскируем PDF
    processed = PDFMasking.process_pdf(
        file_bytes,
        {},
        PATTERNS,
        {}
    )

    if processed is None:
        print("Ошибка обработки PDF")
        return

    masked_pdf, result = processed

    print("\nЗамаскированный текст:")
    print(result.masked_text)

    print("\nСловарь маркеров:")
    print(result.mapping)

    print("\nКоличество замен:")
    print(result.masked_count)

    print("\nНайденные сущности:")

    for ent in result.masked_entities:
        print(ent.entity.value, "->", ent.marker)

    # Проверяем структуру PDF
    with pymupdf.open(
        stream=file_bytes, filetype="pdf"
    ) as original:

        with pymupdf.open(
            stream=masked_pdf, filetype="pdf"
        ) as masked:

            print("\nПроверка структуры PDF:")

            print(
                "Исходное количество страниц:",
                len(original)
            )

            print(
                "Количество страниц после маскирования:",
                len(masked)
            )

            print(
                "Количество страниц сохранено:",
                len(original) == len(masked)
            )

            print(
                "Размеры страниц сохранены:",
                [page.rect for page in original]
                == [page.rect for page in masked]
            )

            print(
                "Текстовый слой отсутствует:",
                all(
                    not page.get_text().strip()
                    for page in masked
                )
            )

    # Создаём отдельную папку для каждого теста,
    # чтобы избежать ошибок перезаписи открытых PDF
    timestamp = datetime.now().strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    folder = Path("test_pdf_output") / timestamp
    folder.mkdir(parents=True, exist_ok=True)

    # Сохраняем PDF
    original_path = folder / "test_original.pdf"
    original_path.write_bytes(file_bytes)

    masked_path = folder / "test_masked.pdf"
    masked_path.write_bytes(masked_pdf)

    # Сохраняем исходные страницы как PNG
    print("\nСохраняем исходные страницы:")

    save_pdf_pages(
        file_bytes,
        folder,
        "original"
    )

    # Сохраняем замаскированные страницы как PNG
    print("\nСохраняем замаскированные страницы:")

    save_pdf_pages(
        masked_pdf,
        folder,
        "masked"
    )

    print("\nВсе файлы сохранены в папке:")
    print(folder.resolve())

    # Открываем замаскированный PDF
    os.startfile(str(masked_path.resolve()))

    # Открываем папку с результатами
    os.startfile(str(folder.resolve()))

    print("\nТест завершён")


if __name__ == "__main__":
    run_pdf_test()