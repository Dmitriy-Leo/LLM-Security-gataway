from dataclasses import dataclass
from openpyxl import Workbook
from io import BytesIO
from file_parser import FileParser, ExcelWord
from masking import masking
from openpyxl.drawing.image import Image as ExcelImage
@dataclass
class ExcelObl:
    cell: ExcelWord
    start: int
    end: int
    marker: str
class ExcelMasking:
    @staticmethod
    def create_excel(cells,masked_images=None):
        workbook = Workbook()
        try:
            if cells:
                sheets_count = max(
                    cell.sheet_index for cell in cells
                ) + 1
            else:
                sheets_count = 1
            while len(workbook.worksheets) < sheets_count:
                workbook.create_sheet()
            for cell in cells:
                sheet = workbook.worksheets[cell.sheet_index]
                new_cell = sheet.cell(
                    row=cell.row,
                    column=cell.column,
                    value=cell.text
                )
                new_cell.data_type = "s"
            if masked_images:
                image_sheet = workbook.create_sheet("Изображения")
                row = 1
                for image_bytes in masked_images.values():
                    image = ExcelImage(BytesIO(image_bytes))
                    image_sheet.add_image(image, f"A{row}")
                    row += int(image.height / 20) + 2
            with BytesIO() as output:
                workbook.save(output)
                return output.getvalue()
        finally:
            workbook.close()
    @staticmethod
    def get_obl(cells, masked_ent):
        replacements = []
        for ent in masked_ent:
            found_cells = FileParser.find_ent_words(
                cells, ent.entity
            )
            if not found_cells:
                return None
            for cell in found_cells:
                local_start = max(
                        ent.entity.start, cell.start
                    ) - cell.start
                local_end = min(
                        ent.entity.end, cell.end
                    ) - cell.start
                replacement = ExcelObl(
                        cell=cell,
                        start=local_start,
                        end=local_end,
                        marker=ent.marker
                    )
                replacements.append(replacement)
        return replacements
    @staticmethod
    def apply_replacements(replacements):
        replacements.sort(
            key=lambda replacement: replacement.start,
            reverse=True
        )
        for replacement in replacements:
            cell = replacement.cell
            start = replacement.start
            end = replacement.end
            marker = replacement.marker
            cell.text = (
                    cell.text[:start]
                    + marker
                    + cell.text[end:]
            )

    @staticmethod
    def process_excel(file_bytes, settings, patterns, ner_settings):
        cells = FileParser.read_excel_words(file_bytes)
        if cells is None:
            return None
        text = FileParser.build_excel_text(cells)
        result = masking(
            text, settings, patterns, ner_settings
        )
        replacements = ExcelMasking.get_obl(
            cells,
            result.masked_entities
        )
        if replacements is None:
            return None
        ExcelMasking.apply_replacements(replacements)
        masked_excel = ExcelMasking.create_excel(cells)
        return masked_excel, result

