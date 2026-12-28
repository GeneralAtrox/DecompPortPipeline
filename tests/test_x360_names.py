"""The names that a project writes for the functions of an Xbox 360 program, against decorated ones."""
import pytest

from matching.x360.names import SourceName, decorated_name, is_same_function
from matching.x360.signature import signature_of

PLAIN, METHOD = "?Ready@@YA_NPAUGun@@@Z", "?Ready@Gun@@SA_NPAU1@@Z"
UNNAMED, UNNAMED_METHOD = "?Ready@?A0x12345678@@YA_NPAUGun@@@Z", "?Ready@?A0x1234@Weapon@@YAXXZ"
TEMPLATE, OF_TEMPLATE = "??$Ready@$0A@@Gun@@SA_NPAU0@@Z", "?Ready@?$Gun@H@@SA_NPAU1@@Z"
POINTER, CONSTANT = "??BGun@@QAAPAUFoo@@XZ", "??BGun@@QBA?BHXZ"
REPEATED = "??$calc@H@math@detail@0@YAHH@Z"  # the digit is the first scope, not the function itself
RIGHT = {
    UNNAMED: ["`anonymous namespace'::Ready", "(anonymous namespace)::Ready", "?A0xaaaa::Ready", "?Ready@?A0x87654321@@YA_NPAUGun@@@Z"],
    UNNAMED_METHOD: ["Weapon::(anonymous namespace)::Ready"],
    METHOD: ["Gun::Ready", "Gun::Ready(Gun *)"],
    TEMPLATE: ["Gun::Ready", "Gun::Ready<0>"],
    OF_TEMPLATE: ["Gun<int>::Ready", "Gun::Ready"],
    POINTER: ["Gun::operator Foo*", "Gun::operator Foo *()"],
    CONSTANT: ["Gun::operator int", "Gun::operator const int() const", "Gun::operator int const"],
    "??BGun@@QBAIXZ": ["Gun::operator unsigned", "Gun::operator unsigned int"],
    "??BGun@@QBAHXZ": ["Gun::operator int", "Gun::operator signed"],
    "??BGun@@QBAFXZ": ["Gun::operator short", "Gun::operator short int"],
    "??BGun@@QBAKXZ": ["Gun::operator unsigned long", "Gun::operator long unsigned int"],
    "??BGun@@QBA_JXZ": ["Gun::operator long long", "Gun::operator __int64"],
    "??BGun@@QBA_KXZ": ["Gun::operator unsigned long long", "Gun::operator unsigned __int64"],
    "??$?8UTag@@U0@@Gun@@QBA_NUTag@@@Z": ["Gun::operator=="],
    "??$?8H@Gun@@QBA_NH@Z": ["Gun::operator==", "Gun::operator==<int>"],
    "??$?MH@Gun@@QBA_NH@Z": ["Gun::operator< <int>"],
    "??MGun@@QBA_NABU0@@Z": ["Gun::operator<", "Gun::operator<(const Gun&) const"],
    REPEATED: ["math::detail::math::calc", "math::detail::math::calc<int>"],
    "?calc@?$math@H@detail@1@SAHH@Z": ["math::detail::math::calc", "math::detail::math<int>::calc"],
}
WRONG = {
    PLAIN: ["`anonymous namespace'::Ready", "(anonymous namespace)::Ready", "Gun::Ready"],
    "?Ready@Game@@YA_NPAUGun@@@Z": ["Game::(anonymous namespace)::Ready"],
    UNNAMED: ["Ready", "Gun::Ready"],
    UNNAMED_METHOD: ["Weapon::Ready"],
    METHOD: ["Gun::Ready<0>", "Gun<int>::Ready"],
    TEMPLATE: ["Gun<int>::Ready"],
    OF_TEMPLATE: ["Gun::Ready<0>"],
    POINTER: [f"Gun::operator {to}" for to in ("unsigned", "signed", "long long", "unsigned char", "long double", "const unsigned", "new")],
    CONSTANT: ["Gun::operator Foo*", "Gun::operator unsigned"],
    "??BGun@@QBADXZ": ["Gun::operator signed char", "Gun::operator unsigned char"],
    "??8Gun@@QBA_NH@Z": ["Gun::operator==<int>"],
    REPEATED: ["calc::detail::math::calc", "math::detail::calc"],
}


@pytest.mark.parametrize(("name", "label"), [(name, label) for name, labels in RIGHT.items() for label in labels])
def test_the_project_may_write_a_name_in_any_usual_way(name, label):
    assert is_same_function(name, label)


@pytest.mark.parametrize(("name", "label"), [(name, label) for name, labels in WRONG.items() for label in labels])
def test_a_name_of_something_else_is_no_name_of_the_function(name, label):
    assert not is_same_function(name, label)


@pytest.mark.parametrize(("name", "parts"), [
    (REPEATED, ("math", "detail", "math", "calc")), ("??$f@$0A@@A@0@YAHH@Z", ("A", "A", "f")),
    ("??$calc@H@math@detail@math2@1@YAHH@Z", ("detail", "math2", "detail", "math", "calc")),
])  # fmt: skip
def test_a_digit_never_repeats_the_name_of_a_function_template(name, parts):
    assert decorated_name(name) == SourceName(parts, (*(False for _ in parts[1:]), True))


@pytest.mark.parametrize("name", [
    "??$?8UTag@@U0@@Gun@@QBA_NUTag@@@Z", "??$?8H@Gun@@QBA_NH@Z", "??$?_5H@Gun@@QAAAAU0@H@Z", "??$?BH@Gun@@QBAHXZ",
])  # fmt: skip
def test_the_signature_of_an_operator_template_is_read(name):
    assert signature_of(name) is not None
