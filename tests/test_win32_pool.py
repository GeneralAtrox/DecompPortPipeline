"""Synthetic node-pool allocation and link evidence."""
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

from matching.win32_pool import allocation_size, node_pool, pool_source


def decode(code):
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return list(md.disasm(bytes.fromhex(code), 0x2000))


def test_size_includes_cookie():
    assert allocation_size(decode("8d045b 8d0cc504000000 51")) == (24, 4)
    assert allocation_size(decode("8bc3 c1e005 83c004 50")) == (32, 4)
    assert allocation_size(decode("8bc3 c1e004 2bc3 83c004 50")) == (15, 4)
    assert allocation_size(decode("8bc3 83c004 52")) is None
    assert allocation_size(decode("8bc7 83c004 50")) is None
    assert allocation_size(decode("83c004 50")) is None


def skeleton(request, link):
    return decode("53 56 57 8bf1 e811000000 8b5c2410 " + request +
                  " e822000000 83c404 8d7804 e833000000 " + link +
                  " 90" * 35 + " c20400")


def test_stride_and_link_agree():
    request = "8bc3 c1e005 83c004 50"
    source, targets = node_pool(skeleton(request, "8d5120 8911"))
    assert "payload[28]" in source and "Node() {}" in source
    assert len(set(targets.values())) == 3
    assert node_pool(skeleton(request, "8d5110 8911")) is None
    assert node_pool(skeleton(request.replace("c004", "c008"), "8d5120 8911")) is None
    assert node_pool(skeleton(request, "8d5120 8910")) is None


def test_indexed_small_nodes():
    source, _ = node_pool(skeleton("8d04dd04000000 50", "8d4cc708 890cc7"))
    assert "payload[4]" in source
    assert "p[i].next=p+i+1" in source
    for invalid in (0, 4, 11, 65540):
        with pytest.raises(ValueError):
            pool_source(invalid)
