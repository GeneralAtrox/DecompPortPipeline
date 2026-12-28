"""Symbol recovery: the five streams and the graph that ranks their claims.

Stream 1 `read_debug_file`, stream 2 `extract_metadata`, stream 3 `match_libraries`,
stream 4 `align_builds`, stream 5 `transplant`. Each `run_*_plants` proves its stream refuses
known faults.

`recover_cold_program` works without any of them, from a stripped Win32 program alone, and
`emit_cold_header` writes what it found as C++. `cold_eval` scores it against a PDB.
"""
from symbols.cold.emit import emit_cold_header
from symbols.cold.model import ColdClass, ColdProgram
from symbols.cold.types import recover_cold_program
from symbols.cross_build import align_builds, run_cross_build_plants
from symbols.cross_game import Donor, match_code, run_cross_game_plants, transplant
from symbols.readers.debug_model import (
    DebugExtraction,
    DebugField,
    DebugFormatError,
    DebugLocal,
    DebugSymbol,
    DebugType,
)
from symbols.readers.debug_readers import read_debug_file
from symbols.graph import STREAMS, SymbolGraph, is_placeholder
from symbols.readers.rtc_rtti_asserts import (
    extract_file_metadata,
    extract_metadata,
    run_debug_rtc_plants,
)
from symbols.sdk_matcher import match_libraries, run_sdk_plants
from symbols.sdk_signature import load_library

__all__ = [
    "STREAMS",
    "ColdClass",
    "ColdProgram",
    "DebugExtraction",
    "DebugField",
    "DebugFormatError",
    "DebugLocal",
    "DebugSymbol",
    "DebugType",
    "Donor",
    "SymbolGraph",
    "align_builds",
    "emit_cold_header",
    "extract_file_metadata",
    "extract_metadata",
    "is_placeholder",
    "load_library",
    "match_code",
    "match_libraries",
    "read_debug_file",
    "recover_cold_program",
    "run_cross_build_plants",
    "run_cross_game_plants",
    "run_debug_rtc_plants",
    "run_sdk_plants",
    "transplant",
]
