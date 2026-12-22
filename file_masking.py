from file_parser import FileParser
from masking import masking
from excel_masking import ExcelMasking
from io import StringIO
from word_masking import WordMasking
from pdf_masking import PDFMasking
from image_masking import Image_masking
from pathlib import Path
import csv
from dataclasses import replace
from masking import MaskEntity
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
    def prepare_file(filename: str, file_bytes: bytes):
        extension = Path(filename).suffix.lower()
        if extension == ".txt":
            text = FileParser.read_txt(file_bytes)
            elements = None
        elif extension == ".csv":
            result = FileParser.read_csv_words(file_bytes)
            if result is None:
                raise FileMaskingError(
                    f"Не удалось прочитать файл: {filename}"
                )
            rows, cells = result
            text = FileParser.build_excel_text(cells)
            elements = (rows, cells)
        elif extension == ".xlsx":
            cells = FileParser.read_excel_words(file_bytes)
            if cells is None:
                raise FileMaskingError(
                    f"Не удалось прочитать файл: {filename}"
                )
            text = FileParser.build_excel_text(cells)
            elements = cells
        elif extension == ".docx":
            elements = FileParser.read_word_elements(file_bytes)
            if elements is None:
                raise FileMaskingError(
                    f"Не удалось прочитать файл: {filename}"
                )
            text = FileParser.build_word_text(elements)
        elif extension in (".png", ".jpg", ".jpeg"):
            words = FileParser.read_image_coord(file_bytes)
            if not words:
                raise FileMaskingError(
                    "Не удалось распознать текст изображения"
                )
            text = FileParser.build_text(words)
            elements = (file_bytes, words)
        elif extension == ".pdf":
            pages = FileParser.read_pdf_pages(file_bytes)
            if pages is None:
                raise FileMaskingError(
                    "Не удалось прочитать страницы PDF"
                )
            words = FileParser.read_pdf_words(pages)
            if not words:
                raise FileMaskingError(
                    "Не удалось распознать текст PDF"
                )
            text = FileParser.build_text(words)
            elements = (file_bytes, pages, words)
        else:
            raise FileMaskingError(
                f"Неподдерживаемый формат файла: {extension}"
            )
        if text is None:
            raise FileMaskingError(
                f"Не удалось прочитать файл: {filename}"
            )
        return text, elements

    @staticmethod
    def combine_text(prompt: str, file_text: str):
        separator = "\n\n"
        combined_text = prompt + separator + file_text
        file_offset = len(prompt) + len(separator)
        return combined_text, file_offset

    @staticmethod
    def split_entities(masked_entities, prompt_length, file_offset):
        prompt_entities = []
        file_entities = []
        for masked_entity in masked_entities:
            entity = masked_entity.entity
            if entity.end <= prompt_length:
                prompt_entities.append(masked_entity)
            elif entity.start >= file_offset:
                file_entity = replace(
                    entity,
                    start=entity.start - file_offset,
                    end=entity.end - file_offset
                )
                file_entities.append(
                    MaskEntity(
                        entity=file_entity,
                        marker=masked_entity.marker
                    )
                )
            else:
                raise FileMaskingError(
                    "Сущность пересекает границу сообщения и файла"
                )
        return prompt_entities, file_entities

    @staticmethod
    def apply_text_replacements(text, masked_entities):
        for item in sorted(
                masked_entities,
                key=lambda item: item.entity.start,
                reverse=True
        ):
            start = item.entity.start
            end = item.entity.end
            text = text[:start] + item.marker + text[end:]
        return text

    @staticmethod
    def create_file(filename, text, elements, masked_entities):
        extension = Path(filename).suffix.lower()
        if extension == ".txt":
            masked_text = FileMasking.apply_text_replacements(
                text, masked_entities
            )
            return masked_text.encode("utf-8")
        elif extension == ".csv":
            rows, cells = elements
            replacements = ExcelMasking.get_obl(
                cells,
                masked_entities
            )
            if replacements is None:
                raise FileMaskingError(
                    "Не удалось определить области замены CSV"
                )
            ExcelMasking.apply_replacements(replacements)
            for cell in cells:
                rows[cell.row - 1][cell.column - 1] = cell.text
            with StringIO(newline="") as output:
                writer = csv.writer(output)
                writer.writerows(rows)
                return output.getvalue().encode("utf-8")
        elif extension == ".xlsx":
            cells = elements
            replacements = ExcelMasking.get_obl(
                cells,
                masked_entities
            )
            if replacements is None:
                raise FileMaskingError(
                    "Не удалось определить области замены Excel"
                )
            ExcelMasking.apply_replacements(replacements)
            return ExcelMasking.create_excel(cells)
        elif extension == ".docx":
            replacements = ExcelMasking.get_obl(
                elements,
                masked_entities
            )
            if replacements is None:
                raise FileMaskingError(
                    "Не удалось определить области замены Word"
                )
            ExcelMasking.apply_replacements(replacements)
            return WordMasking.create_word(elements)
        elif extension in (".png", ".jpg", ".jpeg"):
            image_bytes, words = elements
            regions = Image_masking.get_regions(
                words,
                masked_entities
            )
            if regions is None:
                raise FileMaskingError(
                    "Не удалось определить области замены изображения"
                )
            masked_image = Image_masking.mask_image(
                image_bytes,
                regions
            )
            if masked_image is None:
                raise FileMaskingError(
                    "Не удалось замаскировать изображение"
                )
            return masked_image
        elif extension == ".pdf":
            file_bytes, pages, words = elements
            regions = PDFMasking.get_regions(
                words,
                masked_entities
            )
            if regions is None:
                raise FileMaskingError(
                    "Не удалось определить области замены PDF"
                )
            masked_pages = PDFMasking.mask_pages(
                pages,
                regions
            )
            if masked_pages is None:
                raise FileMaskingError(
                    "Не удалось замаскировать страницы PDF"
                )
            return PDFMasking.create_pdf(
                masked_pages,
                file_bytes
            )
        raise FileMaskingError(
           f"Неподдерживаемый формат файла: {extension}"
        )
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

