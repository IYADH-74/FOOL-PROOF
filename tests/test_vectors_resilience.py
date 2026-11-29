"""Exercises foolproof.vectors.vectorize_bytes against malformed / adversarial /
synthetic byte strings. Every fixture here is hand-built in-process (struct-packed
headers, random bytes via a seeded RNG, or other file formats' magic bytes) --
never a real-world binary or malware sample.

This is the most important file in the suite: vectors.py was hardened tonight
specifically so none of these inputs can crash the scorer.
"""

from __future__ import annotations

import struct

import numpy as np
import pytest

from foolproof import vectors

DIM = vectors.extractor().dim  # read the real dim rather than hardcoding


def _assert_well_formed(bytez: bytes):
    """Common shape/type assertions shared by every resilience case."""
    x, raw, warnings = vectors.vectorize_bytes(bytez)
    assert isinstance(x, np.ndarray)
    assert x.shape == (DIM,)
    assert isinstance(raw, dict)
    assert isinstance(warnings, list)
    assert all(isinstance(w, str) for w in warnings)
    return x, raw, warnings


# --------------------------------------------------------------------------- #
# hand-built minimal PE (DOS header + PE/COFF header + optional header +
# one section), via struct -- sanity-checked against pefile before use.
# --------------------------------------------------------------------------- #

def _build_minimal_pe(section_size_of_raw_data: int | None = None) -> bytes:
    file_alignment = 512
    section_alignment = 4096
    section_data = b"\xC3" * 512  # one page of arbitrary (RET-opcode-filled) code

    # --- DOS header (64 bytes): only e_magic and e_lfanew matter to pefile ---
    dos_header = bytearray(64)
    dos_header[0:2] = b"MZ"
    pe_offset = 64
    struct.pack_into("<I", dos_header, 0x3C, pe_offset)

    # --- COFF file header (20 bytes) ---
    machine = 0x014C          # IMAGE_FILE_MACHINE_I386
    num_sections = 1
    size_of_optional_header = 96 + 16 * 8   # standard IMAGE_OPTIONAL_HEADER32 + 16 data dirs
    characteristics = 0x0102  # EXECUTABLE_IMAGE | 32BIT_MACHINE
    coff = struct.pack("<HHIIIHH", machine, num_sections, 0, 0, 0,
                        size_of_optional_header, characteristics)

    # --- optional header (PE32, 224 bytes incl. 16 data directories) ---
    headers_end = pe_offset + 4 + 20 + size_of_optional_header + 40 * num_sections
    size_of_headers = ((headers_end + file_alignment - 1) // file_alignment) * file_alignment
    pointer_to_raw_data = size_of_headers
    size_of_image = size_of_headers + section_alignment  # header page + 1 section page

    optional = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B,                 # Magic: PE32
        1, 0,                   # Linker version
        len(section_data), 0, 0,   # SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData
        section_alignment,     # AddressOfEntryPoint
        section_alignment,     # BaseOfCode
        0,                      # BaseOfData
        0x400000,               # ImageBase
        section_alignment,     # SectionAlignment
        file_alignment,         # FileAlignment
        0, 0,                   # OS version
        0, 0,                   # Image version
        4, 0,                   # Subsystem version (4.0, arbitrary but valid)
        0,                       # Win32VersionValue
        size_of_image,
        size_of_headers,
        0,                       # CheckSum
        3,                       # Subsystem: IMAGE_SUBSYSTEM_WINDOWS_CUI
        0,                       # DllCharacteristics
        0x100000, 0x1000, 0x100000, 0x1000,  # stack/heap reserve+commit
        0,                       # LoaderFlags
        16,                      # NumberOfRvaAndSizes
    )
    data_directories = b"\x00" * (16 * 8)
    optional_header = optional + data_directories
    assert len(optional_header) == size_of_optional_header

    # --- section header (40 bytes) ---
    name = b".text\x00\x00\x00"
    raw_size = section_size_of_raw_data if section_size_of_raw_data is not None else len(section_data)
    section_header = struct.pack(
        "<8sIIIIIIHHI",
        name,
        len(section_data),        # VirtualSize
        section_alignment,        # VirtualAddress
        raw_size,                 # SizeOfRawData (possibly corrupted by caller)
        pointer_to_raw_data,       # PointerToRawData
        0, 0,                       # relocations / linenumbers pointers
        0, 0,                       # relocation / linenumber counts
        0x60000020,                 # Characteristics: CNT_CODE | MEM_EXECUTE | MEM_READ
    )

    head = bytes(dos_header) + b"PE\x00\x00" + coff + optional_header + section_header
    head = head.ljust(size_of_headers, b"\x00")
    return head + section_data


# --------------------------------------------------------------------------- #
# tests
# --------------------------------------------------------------------------- #

def test_empty_file_reports_warning_and_does_not_raise():
    x, raw, warnings = _assert_well_formed(b"")
    assert np.all(x == 0)
    assert any("empty" in w.lower() for w in warnings)


def test_random_garbage_no_mz_header():
    rng = np.random.default_rng(0)
    bytez = bytes(rng.integers(0, 256, size=4096, dtype=np.uint8))
    x, raw, warnings = _assert_well_formed(bytez)
    assert warnings  # not a Windows PE at all -- must be flagged


def test_mz_header_with_garbage_afterward():
    rng = np.random.default_rng(1)
    bytez = b"MZ" + bytes(rng.integers(0, 256, size=2048, dtype=np.uint8))
    x, raw, warnings = _assert_well_formed(bytez)
    assert warnings  # truncated / garbage e_lfanew -- pefile can't build a PE object


def test_wrong_file_type_zip_magic():
    rng = np.random.default_rng(2)
    bytez = b"PK\x03\x04" + bytes(rng.integers(0, 256, size=1024, dtype=np.uint8))
    x, raw, warnings = _assert_well_formed(bytez)
    assert warnings  # simulates uploading the wrong file type entirely


def test_minimal_valid_pe_parses_cleanly():
    bytez = _build_minimal_pe()

    # sanity-check the hand-built fixture itself before trusting assertions on it
    pefile = pytest.importorskip("pefile")
    pe = pefile.PE(data=bytez)
    assert pe is not None

    x, raw, warnings = _assert_well_formed(bytez)
    assert warnings == []


def test_minimal_pe_with_corrupted_section_size_degrades_without_raising():
    bytez = _build_minimal_pe(section_size_of_raw_data=0x7FFFFFFF)
    # not asserting pefile parses this cleanly -- the point is the absurd field;
    # vectorize_bytes must simply never raise, regardless of what pefile makes of it
    _assert_well_formed(bytez)


def test_over_size_limit_raises_value_error():
    with pytest.raises(ValueError):
        vectors.vectorize_bytes(b"x" * (vectors.MAX_BYTES + 1))
