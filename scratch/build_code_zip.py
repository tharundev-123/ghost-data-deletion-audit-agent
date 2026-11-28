import os
import zipfile

zip_path = "code.zip"
if os.path.exists(zip_path):
    os.remove(zip_path)

excluded_dirs = {"__pycache__", "cache", "scratch", "dataset", "data", ".git", ".idea", ".vscode"}
excluded_extensions = {".pyc", ".pyo", ".pyd"}

with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
    for root, dirs, files in os.walk("code"):
        # Prune excluded directories in-place
        dirs[:] = [d for d in dirs if d not in excluded_dirs]
        for file in sorted(files):
            if any(file.endswith(ext) for ext in excluded_extensions):
                continue
            if file == ".env" or file.endswith(".env"):
                continue
            full_path = os.path.join(root, file)
            # Store with relative path inside zip
            arcname = os.path.relpath(full_path, start=".")
            zipf.write(full_path, arcname)

    # Also include evaluation/ directory at the top level of the zip per AGENTS.md §6.8
    eval_files = ["evaluation_report.md", "usage_report.md"]
    for ef in eval_files:
        src = os.path.join("code", "evaluation", ef)
        if os.path.exists(src):
            zipf.write(src, os.path.join("evaluation", ef))

print(f"Successfully created {zip_path}")
print("Archive contents:")
with zipfile.ZipFile(zip_path, "r") as zipf:
    for info in zipf.infolist():
        print(f"  {info.filename} ({info.file_size} bytes)")
