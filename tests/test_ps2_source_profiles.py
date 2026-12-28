from matching.ps2_profiles import (
    expression_profiles, format_flags, parse_flags, source_options, source_profiles,
)


def test_revisit_baseline_and_preserve_preferred():
    preferred = {"O": "1,p", "ret": "v", "iv": 1}
    options = list(source_options(preferred, loop=True))
    assert preferred == {"O": "1,p", "ret": "v", "iv": 1}
    assert options[:2] == [{}, {"ret": "v", "iv": 1}]
    assert {"ret": "v", "iv": 1, "dup": 0} in options
    assert all("O" not in o for o in options)
    assert len(options) == len({tuple(sorted(o.items())) for o in options})


def test_nonloop_source_options():
    options = list(source_options({}, loop=False))
    assert options.count({}) == 1
    assert not any("iv" in item or "while" in item for item in options)
    assert {"temps": 1} in options


def test_source_settings_are_scoped():
    flags = ("-O1,p", "-Cpp_exceptions", "off", "-sdatathreshold", "0")
    base = ("-O3,p", *flags[1:])
    straight = list(source_profiles(flags, False))
    loop = list(source_profiles(flags, True))
    assert straight == [base, (*base, "-pragma", "opt_common_subs off")]
    assert set(straight) < set(loop)
    assert len(set(loop)) == len(loop) == 7
    assert (*base, "-pragma", "opt_strength_reduction off",
            "-pragma", "opt_common_subs off") in loop
    expr = list(expression_profiles(flags))
    assert expr == [(*base, "-pragma", "opt_arithtransformation off"),
                    (*base, "-pragma", "opt_rebuildconditionals off")]
    for argv in loop + expr:
        assert parse_flags(format_flags(argv)) == argv
