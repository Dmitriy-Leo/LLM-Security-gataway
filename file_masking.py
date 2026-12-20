from file_parser import FileParser
from masking import masking
from excel_masking import ExcelMasking
from io import StringIO
import csv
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