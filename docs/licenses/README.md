# Third-party archive licenses

Phase 1 decompresses ZIP, 7z, and RAR. It does not create RAR, ZIP, or 7z archives.

- `UNRAR_LICENSE.txt` is the UnRAR freeware license (Alexander Roshal). The application shells out to the official `unrar` binary for decompression only. UnRAR source is not vendored. UnRAR code is not used to re-create the RAR compression algorithm, and this project does not develop a RAR (WinRAR) compatible archiver.
- `7ZIP_LICENSE.txt` is the 7-Zip license for use and distribution, including the unRAR license restriction that applies to 7-Zip's RAR decompression engine. 7-Zip is invoked as a fallback extractor. This repository does not include 7-Zip's RAR compressor and does not implement RAR compression.

Sample RAR files under `backend/tests/fixtures/` are decompression fixtures from the rarfile test suite (Copyright 2005-2026 Marko Kreen, ISC-style license: use, copy, modify, and distribute for any purpose with the copyright notice preserved; the software is provided as is). They are test data, not compression code. The encrypted samples use the published test password from that suite.
