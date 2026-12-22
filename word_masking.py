from file_parser import FileParser
from masking import masking
from excel_masking import ExcelMasking
from docx import Document
from io import BytesIO


class WordMasking:
    @staticmethod
    def process_word(file_bytes, settings, patterns, ner_settings):
        elements = FileParser.read_word_elements(file_bytes)
        if elements is None:
            return None
        text = FileParser.build_word_text(elements)
        result = masking(text, settings, patterns, ner_settings)

        replacements = ExcelMasking.get_obl(
            elements,
            result.masked_entities
        )
        if replacements is None:
            return None
        ExcelMasking.apply_replacements(replacements)
        masked_word = WordMasking.create_word(elements)
        return masked_word, result
    @staticmethod
    def create_word(elements,masked_images=None):
        document = Document()
        tables = {}
        for element in elements:
            if element.element_type=="PARAGRAPH":
                document.add_paragraph(element.text)
            elif element.element_type == "CELL":
                if element.element_index not in tables:
                    table_cells = []
                    for item in elements:
                        if item.element_index == element.element_index:
                            table_cells.append(item)
                    rows_count = max(item.row for item in table_cells) + 1
                    cols_count = max(item.column for item in table_cells) + 1
                    tables[element.element_index] = document.add_table(
                        rows=rows_count,
                        cols=cols_count
                    )
                table = tables[element.element_index]
                table.cell(element.row, element.column).text = element.text
        if masked_images:
            for image_bytes in masked_images.values():
                document.add_picture(BytesIO(image_bytes))
        with BytesIO() as output:
            document.save(output)
            return output.getvalue()


