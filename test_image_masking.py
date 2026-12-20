from PIL import Image, ImageDraw, ImageFont
from io import BytesIO
from image_masking import Image_masking
from masking import PATTERNS


# Создаём тестовое изображение
image = Image.new("RGB", (1100, 400), "white")
draw = ImageDraw.Draw(image)

font = ImageFont.truetype(
    "C:/Windows/Fonts/arial.ttf",
    32
)

text = (
    "ФИО: Иванов Иван Иванович\n"
    "Телефон: +7 900 000-00-00\n"
    "Email: test@example.com\n"
    "Паспорт: 4508 123456\n"
    "Дата рождения: 15.06.2003"
)

draw.multiline_text(
    (30, 30),
    text,
    font=font,
    fill="black",
    spacing=20
)

# Преобразуем изображение в байты
with BytesIO() as buffer:
    image.save(buffer, format="PNG")
    image_bytes = buffer.getvalue()

# Все категории маскировки включены
settings = {}
ner_settings = {}

# Запускаем обработку изображения
processed = Image_masking.process_image(
    image_bytes,
    settings,
    PATTERNS,
    ner_settings
)

if processed is None:
    print("Ошибка обработки изображения")

else:
    masked_image, result = processed

    print("Замаскированный текст:")
    print(result.masked_text)

    print("\nСловарь маркеров:")
    print(result.mapping)

    print("\nКоличество замен:")
    print(result.masked_count)

    # Сохраняем обработанное тестовое изображение
    with open("test_masked.png", "wb") as file:
        file.write(masked_image)

    # Открываем обработанное изображение
    with Image.open(BytesIO(masked_image)) as output:
        output.show()

    print("\nТест завершён")