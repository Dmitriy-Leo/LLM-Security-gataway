from file_parser import FileParser
from masking import masking
from image_masking import ImageObl, Image_masking
import pymupdf

class PDFMasking:
    @staticmethod
    def process_pdf(file_bytes, settings, patterns, ner_settings):
        pages = FileParser.read_pdf_pages(file_bytes)
        if pages is None:
            return None
        words = FileParser.read_pdf_words(pages)

        if words is None:
            return None
        text = FileParser.build_text(words)

        result = masking(text, settings, patterns, ner_settings)
        regions = PDFMasking.get_regions(
            words, result.masked_entities
        )
        if regions is None:
            return None
        masked_pages = PDFMasking.mask_pages(pages, regions)
        if masked_pages is None:
            return None
        masked_pdf = PDFMasking.create_pdf(
            masked_pages, file_bytes
        )
        return masked_pdf, result
    @staticmethod
    def get_regions(words, masked_entities):
        regions = {}
        for ent in masked_entities:
            found_words = FileParser.find_ent_words(
                words, ent.entity
            )
            if not found_words:
                return None
            page_words = {}
            for word in found_words:
                if word.page_index not in page_words:
                    page_words[word.page_index] = []
                page_words[word.page_index].append(word)
            for page_index, spis_words in page_words.items():
                region = ImageObl(spis_words, ent.marker)
                if page_index not in regions:
                    regions[page_index] = []
                regions[page_index].append(region)
        return regions

    @staticmethod
    def mask_pages(pages, regions):
        masked_pages=[]
        for page_index, page in enumerate(pages):
            page_regions = regions.get(page_index, [])
            mask=Image_masking.mask_image(page, page_regions)
            if mask is None:
                return None
            masked_pages.append(mask)
        return masked_pages

    @staticmethod
    def create_pdf(masked_pages, file_bytes):
        with pymupdf.open(
                stream=file_bytes, filetype="pdf"
        ) as source:
            with pymupdf.open() as document:
                for page_index, image_bytes in enumerate(masked_pages):
                    source_page = source[page_index]

                    new_page = document.new_page(
                        width=source_page.rect.width,
                        height=source_page.rect.height
                    )
                    new_page.insert_image(
                        new_page.rect,
                        stream=image_bytes
                    )
                return document.tobytes()
