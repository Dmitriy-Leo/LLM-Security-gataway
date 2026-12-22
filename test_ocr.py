import os, subprocess
from dotenv import load_dotenv
load_dotenv()

TESSERACT_PATH = os.getenv("TESSERACT_PATH", "tesseract")

# простая проверка языков
r = subprocess.run([TESSERACT_PATH, "--list-langs"], capture_output=True, text=True)
print("STDOUT:", r.stdout)
print("STDERR:", r.stderr)