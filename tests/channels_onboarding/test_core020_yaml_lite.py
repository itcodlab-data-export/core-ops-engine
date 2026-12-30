"""CORE-020: strict YAML subset parser."""
import pytest

from core_os.cluster.errors import YamlLiteError
from core_os.cluster.yaml_lite import MAX_BYTES, loads


def test_nested_mapping_lists_and_scalars():
    doc = loads("""
# comment
a: 1
b: true
c: null
d: "quoted # not a comment"
e: plain text   # trailing comment
f: [x, 'y', 3]
g:
  h: -2
  i:
    - one
    - "two"
empty:
""")
    assert doc == {"a": 1, "b": True, "c": None, "d": "quoted # not a comment", "e": "plain text",
                   "f": ["x", "y", 3], "g": {"h": -2, "i": ["one", "two"]}, "empty": None}


@pytest.mark.parametrize("text", [
    "a: 1\na: 2",                      # duplicate key
    "a:\n\tb: 1",                      # tab
    "a: &anchor 1",                    # anchor
    "a: *alias",                       # alias
    "a: !!python/object x",            # tag
    "a: {b: 1}",                       # flow mapping
    "a: [1, [2]]",                     # nested flow
    "a: [1, 2",                        # unclosed
    "---\na: 1",                       # multi-doc
    "a: 1\n   b: 2",                   # bad indentation
    "  a: 1",                          # top level indented
    "- 1\n- 2",                        # top level list
    "a:\n  - b: 1",                    # list of mappings
    "a:\n  - 1\n  b: 2",               # mixed list / mapping
    "a: 'unterminated",                # bad quote
    "just text",                       # not key: value
    "a:b",                             # missing space
    "a: b: c",                         # mapping in value
    "",                                # empty
    "a: |\n  block",                   # block scalar
])
def test_refused_inputs(text):
    with pytest.raises(YamlLiteError):
        loads(text)


def test_size_and_depth_limits():
    with pytest.raises(YamlLiteError):
        loads("a: " + "x" * MAX_BYTES)
    deep = "".join(f"{'  ' * i}k{i}:\n" for i in range(8)) + "  " * 8 + "v: 1"
    with pytest.raises(YamlLiteError):
        loads(deep)


def test_error_message_carries_line_not_value():
    with pytest.raises(YamlLiteError) as err:
        loads("ok: 1\nsecretvalue{{: 2")
    assert err.value.line == 2 and "{{" not in str(err.value)
