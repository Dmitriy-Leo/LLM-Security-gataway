import csv
from docx.opc.exceptions import PackageNotFoundError
from docx import Document
from docx.text.paragraph import Paragraph
from docx.table import Table
from docx.opc.exceptions import PackageNotFoundError
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException
from zipfile import BadZipFile
import pymupdf
from io import StringIO,BytesIO
from zipfile import BadZipFile
from pathlib import Path
# доступ к файлам через оперативную память, чтобы ПДн не оставить на диске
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
            ".pdf": FileParser.read_pdf
        }
        parser = parsers.get(extension)
        if parser is None:
            print("Неподдерживаемый формат файла")
            return None
        return parser(file_bytes)
