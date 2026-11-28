"""
Media Reader module.
Extracts text from images (via local Tesseract OCR with graceful fallback)
and PDF documents (via pure-Python stream decoding).
Implements on-disk caching in cache/ for fast, deterministic reruns.
"""

import base64
import json
import logging
import os
import re
import shutil
import subprocess
import zlib
from pathlib import Path
from typing import Dict, Optional, Union
from code.config import CACHE_DIR, TESSERACT_CMD

logger = logging.getLogger(__name__)


class MediaReader:
    """Reads media files (images, PDFs) with on-disk caching and fallback handling."""

    def __init__(
        self,
        cache_dir: Union[str, Path] = CACHE_DIR,
        tesseract_cmd: str = TESSERACT_CMD,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_file = self.cache_dir / "media_cache.json"
        self.cache: Dict[str, str] = self._load_cache()

        # Check Tesseract availability
        self.tesseract_cmd = tesseract_cmd
        self.has_tesseract = self._check_tesseract()

    def _load_cache(self) -> Dict[str, str]:
        """Loads cached media text extraction from disk."""
        if self.cache_file.exists():
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.warning("Could not load media cache: %s", e)
        return {}

    def _save_cache(self) -> None:
        """Persists media cache to disk."""
        try:
            with open(self.cache_file, "w", encoding="utf-8") as f:
                json.dump(self.cache, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.warning("Could not save media cache: %s", e)

    def _check_tesseract(self) -> bool:
        """Checks if Tesseract binary is available on the host system."""
        if self.tesseract_cmd and os.path.isfile(self.tesseract_cmd):
            return True
        if shutil.which("tesseract"):
            return True
        logger.warning(
            "Tesseract executable not found. Image OCR will fallback to cached entries or empty text."
        )
        return False

    def extract_text_from_image(self, image_path: Union[str, Path]) -> str:
        """Extracts text from an image using Tesseract OCR, with disk cache and graceful fallback."""
        rel_key = str(Path(image_path).as_posix())
        if rel_key in self.cache:
            return self.cache[rel_key]

        if not Path(image_path).exists():
            logger.warning("Image file does not exist: %s", image_path)
            return ""

        if not self.has_tesseract:
            logger.warning("Skipping OCR for %s (Tesseract not available)", image_path)
            return ""

        cmd_executable = self.tesseract_cmd if (self.tesseract_cmd and os.path.isfile(self.tesseract_cmd)) else "tesseract"
        try:
            result = subprocess.run(
                [cmd_executable, str(image_path), "stdout"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=True,
            )
            extracted = result.stdout.strip()
            self.cache[rel_key] = extracted
            self._save_cache()
            return extracted
        except Exception as e:
            logger.warning("Tesseract OCR failed on %s: %s", image_path, e)
            return ""

    def extract_text_from_pdf(self, pdf_path: Union[str, Path]) -> str:
        """Extracts text from a PDF document using pure-Python stream decoding."""
        rel_key = str(Path(pdf_path).as_posix())
        if rel_key in self.cache:
            return self.cache[rel_key]

        p = Path(pdf_path)
        if not p.exists():
            logger.warning("PDF file does not exist: %s", pdf_path)
            return ""

        try:
            with open(p, "rb") as fp:
                data = fp.read()

            objs = re.findall(rb"(<<.*?>>)\s*stream\r?\n(.*?)endstream", data, re.DOTALL)
            text_chunks = []
            for header, stream in objs:
                try:
                    raw = stream.strip()
                    if b"ASCII85Decode" in header:
                        if not raw.endswith(b"~>"):
                            raw += b"~>"
                        raw = base64.a85decode(raw, adobe=True)
                    if b"FlateDecode" in header:
                        raw = zlib.decompress(raw)

                    # Extract PDF string tokens
                    chunks = re.findall(rb"\((.*?)\)\s*T[j*]", raw)
                    text_chunks.extend([c.decode("latin1", errors="ignore") for c in chunks])
                except Exception:
                    pass

            extracted = " ".join(text_chunks).strip()
            self.cache[rel_key] = extracted
            self._save_cache()
            return extracted
        except Exception as e:
            logger.warning("PDF extraction failed on %s: %s", pdf_path, e)
            return ""

    def extract_text(self, file_path: Union[str, Path]) -> str:
        """General dispatcher to extract text from image or PDF."""
        p = Path(file_path)
        ext = p.suffix.lower()
        if ext in [".png", ".jpg", ".jpeg", ".tiff", ".bmp", ".webp"]:
            return self.extract_text_from_image(p)
        elif ext == ".pdf":
            return self.extract_text_from_pdf(p)
        return ""
