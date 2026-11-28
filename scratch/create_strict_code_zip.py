import os
import zipfile

zip_path = "code.zip"
if os.path.exists(zip_path):
    os.remove(zip_path)

excluded_dirs = {"__pycache__", "cache", "scratch", "dataset", "data", ".git", ".idea", ".vscode", "virtualenvs", "node_modules", "build"}
excluded_extensions = {".pyc", ".pyo", ".pyd"}

with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
    for root, dirs, files in os.walk("code"):
        # Prune excluded directories in-place so os.walk doesn't descend into them
        dirs[:] = [d for d in dirs if d not in excluded_dirs]
        for file in sorted(files):
            if any(file.endswith(ext) for ext in excluded_extensions):
                continue
            if file == ".env" or file.endswith(".env") or file == "output.csv" or file == "log.txt":
                continue
            full_path = os.path.join(root, file)
            # Ensure every file starts with code/
            arcname = os.path.relpath(full_path, start=".").replace("\\", "/")
            if not arcname.startswith("code/"):
                arcname = "code/" + arcname
            zipf.write(full_path, arcname)

print("Files in code.zip:")
with zipfile.ZipFile(zip_path, "r") as zipf:
    for name in zipf.namelist():
        print(name)
