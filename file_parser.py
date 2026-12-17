import csv
class FileParser:
    @staticmethod
    def read_txt(filename):
        try:
            with open(filename, 'r', encoding='utf-8') as file:
                text = file.read()
            return text
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except FileNotFoundError:
            print("Файл не найден")
        except PermissionError:
            print("Нет доступа к файлу")
        return None
    def read_csv(filename):
        rows = []
        try:
            with open(filename, 'r', encoding='utf-8', newline='') as file:
                reader = csv.reader(file)
                for row in reader:
                    rows.append(','.join(row))
                text = '\n'.join(rows)
            return text
        except UnicodeDecodeError:
            print("Ошибка декодирования")
        except FileNotFoundError:
            print("Файл не найден")
        except PermissionError:
            print("Нет доступа к файлу")
        return None