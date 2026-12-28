"""Ground B's Mode C: functions of the GameCube game that are written anew, so that their bytes do not
match, and are judged by what they do. The original is the retail DOL's own code. The candidate is
what the real mwcceppc makes of the C below. `modes.ppc_model` works both out, and neither is started.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from formats import ObjectUnit
from modes.mode_c_mutants import EquivalentTag
from modes.mode_c_oracle import CandidateError, OracleReport, judge_mode_c
from modes.mode_c_ppc import PpcFunction, PpcOracleBackend
from modes.mode_c_vectors import Parameter
from projects.dtk.debug_pair import DEBUG, at_level
from projects.dtk.mwcc import SourceCompiler, sdk_compiler
from games.skies.holdout import Ground
from symbols.function_starts import fixed_registers

_TYPES = "typedef unsigned char u8;\ntypedef unsigned short u16;\ntypedef unsigned long u32;\n"


@dataclass(frozen=True)
class Case:
    """`source` is where the flags of the compile come from. `text` is the candidate."""

    symbol: str
    source: str
    parameters: tuple[Parameter, ...]
    text: str
    returns: int = 32
    callees: Mapping[str, int] = field(default_factory=dict)
    equivalents: tuple[EquivalentTag, ...] = ()


_SHIFTS = """
    if (format == 0 || format == 8 || format == 14 || format == 32 || format == 48) {
        across = 3;
        down = 3;
    } else if (format == 1 || format == 2 || format == 9 || format == 17 || format == 34
               || format == 39 || format == 40 || format == 41 || format == 42 || format == 57
               || format == 58) {
        across = 3;
        down = 2;
    } else if (format == 3 || format == 4 || format == 5 || format == 6 || format == 10
               || format == 19 || format == 22 || format == 35 || format == 43 || format == 44
               || format == 60) {
        across = 2;
        down = 2;
    }
"""
_SIDE, _FORMAT = Parameter("int", 16, high=1024), Parameter("int", high=63)
TEXTURE_SIZE = Case(
    "GXGetTexBufferSize", "src/gx/GXTexture.c",
    (_SIDE, _SIDE, _FORMAT, Parameter("int", 8, high=1), Parameter("int", 8, high=11)),
    _TYPES + """
u32 GXGetTexBufferSize(u16 width, u16 height, u32 format, u8 mipmap, u8 max_lod);

u32 GXGetTexBufferSize(u16 width, u16 height, u32 format, u8 mipmap, u8 max_lod)
{
    u32 w = width;
    u32 h = height;
    u32 left = 1;
    u32 total = 0;
    u32 across = 0;
    u32 down = 0;
    u32 size = 32;
""" + _SHIFTS + """
    if (format == 6 || format == 22)
        size = 64;
    if (mipmap == 1)
        left = max_lod;
    while (left != 0) {
        total += size * (((w + (1 << across) - 1) >> across) * ((h + (1 << down) - 1) >> down));
        if (w == 1 && h == 1)
            break;
        w = w > 1 ? w >> 1 : 1;
        h = h > 1 ? h >> 1 : 1;
        left--;
    }
    return total;
}
""",
)  # fmt: skip
TILE_COUNT = Case(
    "__GetImageTileCount", "src/gx/GXTexture.c",
    (_FORMAT, _SIDE, _SIDE, *[Parameter("buffer", size=4)] * 3),
    _TYPES + """
void __GetImageTileCount(u32 format, u16 wd, u16 ht, u32 *rows, u32 *columns, u32 *parts);

void __GetImageTileCount(u32 format, u16 wd, u16 ht, u32 *rows, u32 *columns, u32 *parts)
{
    u32 across = 0;
    u32 down = 0;
""" + _SHIFTS + """
    *parts = 1;
    if (format == 6 || format == 22)
        *parts = 2;
    *columns = ht == 0 ? 1 : (ht + (1 << down) - 1) >> down;
    *rows = wd == 0 ? 1 : (wd + (1 << across) - 1) >> across;
}
""", returns=0,
)  # fmt: skip
TRANSFER = Case(
    "EXIImmEx", "src/exi/EXIBios.c",
    (Parameter("int", high=2), Parameter("buffer", size=32), Parameter("int", high=24), Parameter("int", high=2)),
    _TYPES + """
int EXIImm(long chan, void *buf, long len, u32 mode, void *callback);
int EXISync(long chan);
int EXIImmEx(long chan, void *buf, long len, u32 mode);

int EXIImmEx(long chan, void *buf, long len, u32 mode)
{
    u8 *from = buf;
    long part;

    for (; len != 0; len -= part) {
        part = 4;
        if (len < 4)
            part = len;
        if (EXIImm(chan, from, part, mode, 0) == 0 || EXISync(chan) == 0)
            return 0;
        from += part;
    }
    return 1;
}
""", callees={"EXIImm": 5, "EXISync": 1},
    equivalents=(
        EquivalentTag("const-16-2c7aa143", "len < 5: a length of 4 gives 4 on both ways", "Ground B"),
        EquivalentTag("relop-16-e3afef5f", "len <= 4: a length of 4 gives 4 on both ways", "Ground B"),
    ),
)  # fmt: skip
CASES = (TEXTURE_SIZE, TILE_COUNT, TRANSFER)


@dataclass
class Behaviour:
    """The oracle for one case, with every candidate compiled at the level that is asked for."""

    ground: Ground
    case: Case
    compiler: SourceCompiler
    backend: PpcOracleBackend

    @property
    def original(self) -> bytes:
        one = self.backend.original
        return one.image.read_va(one.va, one.size)

    def judge(self, text: str | None = None, **settings: object) -> OracleReport:
        settings.setdefault("equivalents", self.case.equivalents)
        return judge_mode_c(self.backend, self.case.text if text is None else text, **settings)

    def compiled(self) -> bytes:
        return self.backend.compile(self.case.text).slice_symbol(self.case.symbol).raw_bytes


def behaviour(ground: Ground, case: Case, *, is_debug: bool = False) -> Behaviour:
    """`is_debug` compiles the candidate with `-O0 -g`: other code for the same C."""
    image, va = ground.target.image, ground.names[case.symbol]
    job = sdk_compiler(ground.sdk, case.source)
    compiler = SourceCompiler({case.source: at_level(job, DEBUG) if is_debug else job})

    def compile_text(text: str) -> ObjectUnit:
        made = compiler.compile(case.source, text.encode())
        if made.unit is None:
            raise CandidateError(made.error[-300:])
        return made.unit

    original = PpcFunction(image, va, ground.functions[va][1], ground.names, fixed_registers(image))
    backend = PpcOracleBackend(
        original, case.symbol, case.parameters, compile_text, case.callees, case.returns
    )  # fmt: skip
    return Behaviour(ground, case, compiler, backend)
