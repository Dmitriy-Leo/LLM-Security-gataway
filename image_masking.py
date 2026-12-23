from PIL import Image, ImageDraw, ImageFont
from io import BytesIO
from dataclasses import dataclass
from file_parser import OCRWord
from file_parser import FileParser
from masking import masking

@dataclass
class ImageObl:
    words: list [OCRWord]
    marker: str

    @staticmethod
    def get_line_bounds(region):
        lines = {}
        for word in region.words:
            key = (
                word.page_num,
                word.block_num,
                word.par_num,
                word.line_num
            )
            if key not in lines:
                lines[key] = []
            lines[key].append(word)
        bounds = []
        for line_words in lines.values():
            line_region = ImageObl(line_words, region.marker)
            bounds.append(
                ImageObl.get_obl_bounds(line_region)
            )
        return bounds
    @staticmethod
    def get_obl_bounds(region):
        if not region.words:
            print("Область не содержит слов")
            return None
        x1=min(word.left for word in region.words)
        y1=min(word.top for word in region.words)
        x2=max(word.left+word.width for word in region.words)
        y2=max(word.top+word.height for word in region.words)
        bounds=[x1,y1,x2,y2]
        return bounds
class Image_masking:
    @staticmethod
    def get_marker_font(draw, marker, width, height):
        padding = 2
        font_size = height
        while font_size > 0:
            try:
                font = ImageFont.truetype(
                    "arial.ttf",
                    size=font_size
                )
            except OSError:
                font = ImageFont.load_default(size=font_size)
            bbox = draw.textbbox(
                (0, 0),
                marker,
                font=font
            )
            text_width = bbox[2] - bbox[0]
            text_height = bbox[3] - bbox[1]
            if (text_width <= width - padding * 2
            and text_height <= height - padding * 2):
                return font, bbox
            else:
                font_size -= 1
        return None
    @staticmethod
    # на изображениях прячем ПДн под черным прямоугольником + пишем сверху маркер
    def mask_image(image_bytes: bytes, words):
        with Image.open(BytesIO(image_bytes)) as source:
            image = Image.new("RGB", source.size)
            image.paste(source.convert("RGB"))
        draw = ImageDraw.Draw(image)
        for region in words:
            bounds_list = ImageObl.get_line_bounds(region)
            if not bounds_list:
                return None
            for x1, y1, x2, y2 in bounds_list:
                draw.rectangle(
                    (x1, y1, x2, y2),
                    fill="black"
                )
            for x1, y1, x2, y2 in bounds_list:
                font_result = Image_masking.get_marker_font(
                    draw, region.marker, x2 - x1, y2 - y1
                )
                if font_result is None:
                    continue
                font, bbox = font_result
                draw.text(
                    (x1 + 2 - bbox[0], y1 + 2 - bbox[1]),
                    region.marker,
                    font=font,
                    fill="white"
                )
                break
            else:
                return None
        with BytesIO() as output:
            image.save(output, format="PNG")
            return output.getvalue()

    @staticmethod
    def get_regions(words, masked_entities):
        regions = []
        for ent in masked_entities:
            found_words = FileParser.find_ent_words(
                words, ent.entity
            )
            if not found_words:
                return None
            region = ImageObl(found_words, ent.marker)
            regions.append(region)
        return regions

    @staticmethod
    def process_image(image_bytes, settings, patterns, ner_settings):
        words = FileParser.read_image_coord(image_bytes)
        if not words:
            return None
        text = FileParser.build_text(words)
        if text is None:
            return None
        result = masking(text, settings, patterns, ner_settings)
        regions = Image_masking.get_regions(
            words,
            result.masked_entities
        )
        if regions is None:
            return None
        mask = Image_masking.mask_image(
            image_bytes,
            regions
        )
        if mask is None:
            return None
        return mask, result