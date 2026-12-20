from PIL import Image, ImageDraw
from io import BytesIO
from dataclasses import dataclass
from file_parser import OCRWord
from file_parser import FileParser
from masking import masking
@dataclass
class ImageObl:
    words: list [OCRWords]
    marker: str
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
    # на изображениях прячем ПДн под черным прямоугольником + пишем сверху маркер
    def mask_image(image_bytes: bytes, words):
        with Image.open(BytesIO(image_bytes)) as source:
            image = Image.new("RGB", source.size)
            image.paste(source.convert("RGB"))
        draw = ImageDraw.Draw(image)
        for word in words:
            bounds=ImageObl.get_obl_bounds(word)
            if bounds==None:
                return None
            x1=bounds[0]
            y1=bounds[1]
            x2=bounds[2]
            y2=bounds[3]
            draw.rectangle(
                (x1, y1, x2, y2),
                fill="black")
            draw.text((x1+2, y1+2), word.marker, fill="white")
        with BytesIO() as output:
            image.save(output, format="PNG")
            return output.getvalue()
    @staticmethod
    def process_image(image_bytes, settings, patterns, ner_settings):
        words=FileParser.read_image_coord(image_bytes)
        if not words:
            return None
        text=FileParser.build_text(words)
        if(text is None):
            return None
        result = masking(text, settings, patterns, ner_settings)
        regions=[]
        for ent in result.masked_entities:
            spis=FileParser.find_ent_words(words, ent.entity)
            if not spis:
                return None
            imObl = ImageObl(spis, ent.marker)
            regions.append(imObl)
        mask=Image_masking.mask_image(image_bytes, regions)
        if mask is None:
            return None
        return mask, result