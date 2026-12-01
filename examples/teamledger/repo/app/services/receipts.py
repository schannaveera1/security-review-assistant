import subprocess


def extract_text(pdf_path):
    result = subprocess.run(["pdftotext", pdf_path, "-"], capture_output=True, text=True, timeout=20, check=True)
    return result.stdout
