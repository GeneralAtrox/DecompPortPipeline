"""Load a workspace binary with the address layout declared for this file."""
from dataclasses import replace

from core.codec import require
from formats import FormatError, XexUnsupportedError, load_binary, load_object
from formats.apple_pef import parse_pef
from formats.flat_image import FlatSpec, parse_flat_image, parse_range
from symbols.function_starts import adapter_arch

DREAMCAST_BASE = 0x8C010000


def flat_base_va(base_va: int | str | None, arch: str, key: str) -> int:
    if base_va is None:
        require(arch == "sh4_le", f"{key}: only sh4 has a known load address")
        return DREAMCAST_BASE
    return int(base_va, 0) if isinstance(base_va, str) else base_va


def load_flat_program(path, key: str, base_va: int | str | None, gaps: tuple[str, ...], arch: str):
    norm_arch = adapter_arch(arch)
    base = flat_base_va(base_va, norm_arch, key)
    layout = FlatSpec(base, tuple(map(parse_range, gaps)), norm_arch)
    image = parse_flat_image(path.read_bytes(), layout, path.name, key)
    return replace(image, entry_point=image.sections[0].va)


def parse_binary(binary):
    if binary.spec.pef_member:
        return parse_pef(binary.data, binary.spec.name, binary.key), None
    if binary.build.format == "flat":
        spec, arch = binary.spec, adapter_arch(binary.build.arch)
        base = flat_base_va(spec.base_va, arch, binary.key)
        gaps = tuple(map(parse_range, spec.gaps))
        layout = FlatSpec(base, gaps, arch)
        image = parse_flat_image(binary.data, layout, spec.name, binary.key)
        return replace(image, entry_point=image.sections[0].va), None
    try:
        return load_binary(binary.path, binary.key), None
    except XexUnsupportedError:
        return None, None
    except FormatError as not_program:
        try:
            return None, load_object(binary.path, binary.key)
        except FormatError as not_object:
            raise FormatError(f"{not_program}; as an object: {not_object}") from None
