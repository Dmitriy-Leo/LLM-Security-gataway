from file_parser import FileParser
from masking import masking
from excel_masking import ExcelMasking
from io import StringIO
from word_masking import WordMasking
from pdf_masking import PDFMasking
from image_masking import Image_masking
from pathlib import Path
import csv

class FileMaskingError(Exception):
    pass
class FileMasking:
    @staticmethod
    def process_txt(file_bytes, settings, patterns, ner_settings):
        text=FileParser.read_txt(file_bytes)
        if text is None:
            return None
        result = masking(text, settings, patterns, ner_settings)
        resultBytes=result.masked_text.encode("utf-8")
        return  resultBytes,result

    @staticmethod
    def process_csv(file_bytes, settings, patterns, ner_settings):
        parsed = FileParser.read_csv_words(file_bytes)
        if parsed is None:
            return None
        rows = parsed[0]
        cells = parsed[1]
        text = FileParser.build_excel_text(cells)
        result = masking(text, settings, patterns, ner_settings)
        replacements = ExcelMasking.get_obl(
            cells,
            result.masked_entities
        )
        if replacements is None:
            return None
        ExcelMasking.apply_replacements(replacements)
        for cell in cells:
            rows[cell.row - 1][cell.column - 1] = cell.text
        with StringIO(newline="") as output:
            writer = csv.writer(output)
            writer.writerows(rows)
            masked_bytes = output.getvalue().encode("utf-8")
        return masked_bytes, result

    @staticmethod
    def process_file(
            filename,
            file_bytes,
            settings,
            patterns,
            ner_settings
    ):
        extension = Path(filename).suffix.lower()
        processors = {
            ".txt": FileMasking.process_txt,
            ".csv": FileMasking.process_csv,
            ".docx": WordMasking.process_word,
            ".xlsx": ExcelMasking.process_excel,
            ".pdf": PDFMasking.process_pdf,
            ".png": Image_masking.process_image,
            ".jpg": Image_masking.process_image,
            ".jpeg": Image_masking.process_image
        }
        processor = processors.get(extension)
        if processor is None:
            raise FileMaskingError("Неподдерживаемый формат файла")
        try:
            result = processor(
                file_bytes,
                settings,
                patterns,
                ner_settings
            )
        except Exception as e:
            raise FileMaskingError("Ошибка обработки файла") from e
        if result is None:
            raise FileMaskingError("Обработка завершилась неудачно")
        masked_bytes, masking_result = result
        output_extension = extension

        if extension in (".jpg", ".jpeg"):
            output_extension = ".png"
        output_filename = Path(filename).with_suffix(
            output_extension
        ).name
        mime_types = {
            ".txt": "text/plain",
            ".csv": "text/csv",
            ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ".pdf": "application/pdf",
            ".png": "image/png"
        }
        mime_type = mime_types[output_extension]
        return masked_bytes, masking_result, output_filename, mime_type
        return result