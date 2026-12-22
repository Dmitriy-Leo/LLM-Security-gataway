import csv

from masking import MaskEntity
from dataclasses import replace
from dataclasses import dataclass
from docx.opc.exceptions import PackageNotFoundError
from docx import Document
from docx.text.paragraph import Paragraph
from docx.table import Table
from docx.opc.exceptions import PackageNotFoundError
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException
from zipfile import BadZipFile
import pymupdf
import math
from io import StringIO,BytesIO
from zipfile import ZipFile,BadZipFile
from pathlib import Path
import os
import subprocess
# доступ к файлам через оперативную память, чтобы ПДн не оставить на диске
TESSERACT_PATH = os.getenv("TESSERACT_PATH", "tesseract")
@dataclass
class OCRWord:
    page_num: int
    block_num: int
    par_num: int
    line_num: int
    text: str
    left: int
    top: int
    width: int
    height: int
    confidence: float
    start: int = 0
    end: int = 0
    # этот объект будет хранить распознанное слово и его расположение

@dataclass
class PDFWord(OCRWord):
    page_index: int = 0
@dataclass
class EmbeddedImage:
    name: str
    image_bytes: bytes
    words: list[OCRWord]
    start: int = 0
    end: int = 0
@dataclass
class ExcelWord:
    sheet_index: int
    row: int
    column: int
    text: str
    start: int = 0
    end: int = 0
@dataclass
class WordEl:
    element_index: int
    element_type: str # абзац или ячейка табл
    text: str
    row: int | None = None
    column: int | None = None
    start: int = 0
    end: int = 0 #начало и конец в общем тексте
class FileParser:
    @staticmethod
    def read_txt(file_bytes: bytes):
        try:
            text = file_bytes.decode("utf-8")
            return text
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        return None
    @staticmethod
    def read_csv(file_bytes: bytes):
        rows = []
        try:
            with StringIO(file_bytes.decode("utf-8"), newline="") as file:
                reader = csv.reader(file)
                for row in reader:
                    rows.append(','.join(row))
                text = '\n'.join(rows)
            return text
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except csv.Error:
            print("Ошибка чтения CSV")
        return None

    @staticmethod
    def read_docx(file_bytes: bytes):
        try:
            text = ""
            document = Document(BytesIO(file_bytes))
            for element in document.iter_inner_content():
                if isinstance(element, Paragraph):
                    text += element.text + "\n"
                elif isinstance(element, Table):
                    for row in element.rows:
                        for cell in row.cells:
                            text += cell.text + "\t"
                        text += "\n"
            with ZipFile(BytesIO(file_bytes)) as archive:
                for name in archive.namelist():
                    if name.startswith("word/media/") and not name.endswith("/"):
                        image_bytes = archive.read(name)
                        image_text = FileParser.read_image(image_bytes)
                        if image_text is None:
                            return None
                        text += image_text + "\n"
            return text
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except BadZipFile:
            print("Документ повреждён или не является DOCX")
        except PackageNotFoundError:
            print("Документ не найден или имеет некорректный формат")
        return None

    @staticmethod
    def read_excel(file_bytes: bytes):
        text = ""
        workbook = None
        try:
            workbook = load_workbook(BytesIO(file_bytes), read_only=True)
            for sheet in workbook.worksheets:
                text += sheet.title + "\n"
                for row in sheet.iter_rows(values_only=True):
                    for cell in row:
                        if cell is not None:
                            text += str(cell) + "\t"
                        else:
                            text += "\t"
                    text += "\n"
            with ZipFile(BytesIO(file_bytes)) as archive:
                for name in archive.namelist():
                    if name.startswith("xl/media/") and not name.endswith("/"):
                        image_bytes = archive.read(name)
                        image_text = FileParser.read_image(image_bytes)
                        if image_text is None:
                            return None
                        text += image_text + "\n"
            return text
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except InvalidFileException:
            print("Неподдерживаемый формат Excel")
        except BadZipFile:
            print("Файл повреждён или имеет некорректный формат")
        finally:
            if workbook is not None:
                workbook.close()
        return None

    @staticmethod
    def read_pdf(file_bytes: bytes):
        text=""
        try:
            with pymupdf.open(stream=file_bytes, filetype="pdf") as document:
                if(document.needs_pass):
                    print("Требуется пароль")
                    return None
                for page in document:
                    text+=page.get_text()+"\n"
                    pixmap = page.get_pixmap(dpi=300)
                    image_bytes = pixmap.tobytes("png")
                    image_text = FileParser.read_image(image_bytes)
                    if image_text is None:
                        return None
                    text += image_text + "\n"
                return text
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except pymupdf.EmptyFileError:
            print("Файл пустой")
        except pymupdf.FileDataError:
            print("Файл повреждён или имеет некорректный формат")
        return None

    @staticmethod
    def parse(filename: str, file_bytes: bytes):
        extension = Path(filename).suffix.lower()
        parsers = {
            ".txt": FileParser.read_txt,
            ".csv": FileParser.read_csv,
            ".docx": FileParser.read_docx,
            ".xlsx": FileParser.read_excel,
            ".pdf": FileParser.read_pdf,
    ".png": FileParser.read_image,
    ".jpg": FileParser.read_image,
    ".jpeg": FileParser.read_image
        }
        parser = parsers.get(extension)
        if parser is None:
            print("Неподдерживаемый формат файла")
            return None
        return parser(file_bytes)

    @staticmethod
    def read_image(image_bytes: bytes):
        try:
            result = subprocess.run(
                [
                    TESSERACT_PATH,
                    "stdin",
                    "stdout",
                    "-l",
                    "rus+eng"
                ],
                input=image_bytes,
                capture_output=True,
                timeout=30
            ) # Запуск Tesseract для распознавания текста из изображения без !сохранения на диск!
            if result.returncode != 0:
                print("Ошибка распознавания изображения")
                return None
            text = result.stdout.decode("utf-8")
            return text
        except subprocess.TimeoutExpired:
            print("Превышено время распознавания")
        except FileNotFoundError:
            print("Tesseract не найден")
        except PermissionError:
            print("Нет доступа к запуску Tesseract")
        except UnicodeDecodeError:
            print("Ошибка декодирования текста")
        return None

    @staticmethod
    def read_embedded_images(file_bytes, media_path):
        images = []
        try:
            with ZipFile(BytesIO(file_bytes)) as archive:
                for name in archive.namelist():
                    if not name.startswith(media_path):
                        continue
                    if name.endswith("/"):
                        continue
                    image_bytes = archive.read(name)
                    words = FileParser.read_image_coord(
                        image_bytes
                    )
                    if words is None:
                        return None
                    image = EmbeddedImage(
                        name=name,
                        image_bytes=image_bytes,
                        words=words
                    )
                    images.append(image)
            return images
        except BadZipFile:
            print("Некорректный архив документа")
        return None

    @staticmethod
    def read_image_coord( image_bytes: bytes,
    language: str = "eng+rus"):
        try:
            result = subprocess.run(
                [
                    TESSERACT_PATH,
                    "stdin",
                    "stdout",
                    "-l",
                    language,
                    "tsv"
                ],
                input=image_bytes,
                capture_output=True,
                timeout=30
            )
            if result.returncode != 0:
                print("Ошибка распознавания изображения")
                return None
            text = result.stdout.decode("utf-8")
            reader = csv.DictReader(
                StringIO(text),
                delimiter="\t",
                quoting=csv.QUOTE_NONE
            )
            words = []
            for row in reader:
                if row["level"] != "5":
                    continue
                if not row["text"].strip():
                    continue
                word = OCRWord(
                    page_num=int(row["page_num"]),
                    block_num=int(row["block_num"]),
                    par_num=int(row["par_num"]),
                    line_num=int(row["line_num"]),
                    text=row["text"],
                    left=int(row["left"]),
                    top=int(row["top"]),
                    width=int(row["width"]),
                    height=int(row["height"]),
                    confidence=float(row["conf"])
                )
                words.append(word)
            return words
        except subprocess.TimeoutExpired:
            print("Превышено время распознавания")
        except FileNotFoundError:
            print("Tesseract не найден")
        except PermissionError:
            print("Нет доступа к запуску Tesseract")
        except UnicodeDecodeError:
            print("Ошибка декодирования текста")
        except (csv.Error, ValueError, KeyError, TypeError):
            print("Ошибка обработки результатов OCR")
        return None
    @staticmethod
    def build_text(spis_OCRWord):
        text=""
        preline=None
        for word in spis_OCRWord:
            if isinstance(word, PDFWord):
                page_index = word.page_index
            else:
                page_index = 0
            current_line = (page_index,
                word.page_num,
                word.block_num,
                word.par_num,
                word.line_num
            )

            if preline is not None:
                if current_line == preline:
                    text += " "
                else:
                    text += "\n"
            word.start=len(text)
            text+=word.text
            word.end=len(text)
            preline=current_line
        return text

    @staticmethod
    def build_document_text(text, images):
            for image in images:
                text += "\n\n"
                image.start = len(text)
                image_text = FileParser.build_text(image.words)
                text += image_text
                image.end = len(text)
            return text

    @staticmethod
    def find_ent_words(words, entity):
        ent_words = []
        for word in words:
            if word.start < entity.end and word.end > entity.start:
                ent_words.append(word)
        return ent_words

    @staticmethod
    def read_excel_words(file_bytes: bytes):
        cells = []
        workbook = None
        try:
            workbook = load_workbook(
                BytesIO(file_bytes),
                read_only=True
            )
            for sheet_index, sheet in enumerate(workbook.worksheets):
                for row_index, row in enumerate(
                        sheet.iter_rows(), start=1
                ):
                    for column_index, cell in enumerate(row, start=1):
                        if cell.value is None:
                            continue
                        if cell.data_type == "f":
                            print("Формулы пока не поддерживаются")
                            return None
                        excel_cell = ExcelWord(
                            sheet_index=sheet_index,
                            row=row_index,
                            column=column_index,
                            text=str(cell.value)
                        )
                        cells.append(excel_cell)
            return cells
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except InvalidFileException:
            print("Неподдерживаемый формат Excel")
        except BadZipFile:
            print("Файл повреждён или имеет некорректный формат")
        finally:
            if workbook is not None:
                workbook.close()
        return None
    @staticmethod
    def build_excel_text(spisExcelWords):
        text=""
        prev_sheet=None
        prev_row=None
        for cell in spisExcelWords:
            if prev_sheet is not None:
                if cell.sheet_index != prev_sheet:
                    text += "\n\n"
                elif cell.row != prev_row:
                    text += "\n"
                else:
                    text += "\t"
            cell.start=len(text)
            text+=cell.text
            cell.end=len(text)
            prev_sheet=cell.sheet_index
            prev_row=cell.row
        return text
    @staticmethod
    def read_csv_words(file_bytes):
        rows = []
        cells = []
        try:
            with StringIO(file_bytes.decode("utf-8"), newline="") as file:
                reader = csv.reader(file)
                for row_index, row in enumerate(reader, start=1):
                    rows.append(row)
                    for column_index, cell in enumerate(row, start=1):
                        if cell == "":
                            continue
                        excelWord = ExcelWord(0, row_index, column_index, cell)
                        cells.append(excelWord)
                return rows, cells
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except csv.Error:
            print("Ошибка чтения CSV")
        return None

    @staticmethod
    def read_word_elements(file_bytes: bytes):
        elements = []
        try:
            document = Document(BytesIO(file_bytes))
            for index, element in enumerate(document.iter_inner_content()):
                if isinstance(element, Paragraph):
                    wordelemet = WordEl(
                        element_index=index,
                        element_type="PARAGRAPH",
                       text=element.text
                    )
                    elements.append(wordelemet)
                elif isinstance(element, Table):
                    for row_index, row in enumerate(element.rows):
                        for cell_index, cell in enumerate(row.cells):
                            cellel = WordEl(
                                element_index=index,
                                element_type="CELL",
                                text=cell.text,
                                row=row_index,
                                column=cell_index
                            )
                            elements.append(cellel)
            return elements
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except BadZipFile:
            print("Документ повреждён или не является DOCX")
        except PackageNotFoundError:
            print("Документ имеет некорректный формат")
        return None

    @staticmethod
    def build_word_text(elements):
        text=""
        for element in elements:
            if text != "":
                text += "\n"
            element.start=len(text)
            text+=element.text
            element.end=len(text)
        return text
    @staticmethod
    def read_pdf_pages(file_bytes: bytes):
        pages=[]
        try:
            with pymupdf.open(stream=file_bytes, filetype="pdf") as document:
                if (document.needs_pass):
                    print("Требуется пароль")
                    return None
                for page in document:
                    pixmap = page.get_pixmap(dpi=300)
                    image_bytes = pixmap.tobytes("png")
                    pages.append(image_bytes)
                return pages
        except pymupdf.EmptyFileError:
            print("Файл пустой")
        except pymupdf.FileDataError:
            print("Файл повреждён или имеет некорректный формат")
        return None

    @staticmethod
    def read_pdf_words(pages):
        words=[]
        for page_index, page in enumerate(pages):
            raspoznan=FileParser.read_image_coord(page)
            if raspoznan is None:
                return None
            for word in raspoznan:
                pdf_word = PDFWord(
                    text=word.text,
                    left=word.left,
                    top=word.top,
                    width=word.width,
                    height=word.height,
                    confidence=word.confidence,
                    page_num=word.page_num,
                    block_num=word.block_num,
                    par_num=word.par_num,
                    line_num=word.line_num,
                    page_index=page_index)
                words.append(pdf_word)
        return words




