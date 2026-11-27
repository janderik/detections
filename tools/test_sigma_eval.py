"""Testes do próprio avaliador (pytest tools/)."""
import pytest

from sigma_eval import SigmaEvalError, matches


def rule(detection: dict) -> dict:
    return {"detection": detection}


def test_map_is_and_list_is_or():
    r = rule({"sel": {"A": "x", "B": ["y", "z"]}, "condition": "sel"})
    assert matches(r, {"A": "x", "B": "z"})
    assert not matches(r, {"A": "x", "B": "w"})
    assert not matches(r, {"A": "q", "B": "y"})


def test_case_insensitive_by_default_and_cased():
    assert matches(rule({"s": {"A": "Hello"}, "condition": "s"}), {"A": "hELLO"})
    assert not matches(rule({"s": {"A|cased": "Hello"}, "condition": "s"}), {"A": "hello"})


@pytest.mark.parametrize("mod,value,event,expected", [
    ("contains", "ell", "hello", True),
    ("startswith", "he", "hello", True),
    ("startswith", "lo", "hello", False),
    ("endswith", "\\cmd.exe", "C:\\Windows\\System32\\cmd.exe", True),
    ("endswith", "\\cmd.exe", "C:\\Windows\\System32\\cmd.exe.bak", False),
])
def test_string_modifiers(mod, value, event, expected):
    assert matches(rule({"s": {f"F|{mod}": value}, "condition": "s"}), {"F": event}) is expected


def test_all_modifier():
    r = rule({"s": {"C|contains|all": ["delete", "shadows"]}, "condition": "s"})
    assert matches(r, {"C": "vssadmin delete shadows /all"})
    assert not matches(r, {"C": "vssadmin list shadows"})


def test_windash_accepts_slash_dash_and_unicode_dash():
    r = rule({"s": {"C|windash|contains": "/create"}, "condition": "s"})
    for cmd in ("schtasks /create", "schtasks -create", "schtasks \u2013create"):
        assert matches(r, {"C": cmd}), cmd
    assert not matches(r, {"C": "schtasks /query"})


def test_regex_is_case_sensitive_unless_flagged():
    assert not matches(rule({"s": {"C|re": "abc"}, "condition": "s"}), {"C": "ABC"})
    assert matches(rule({"s": {"C|re": "(?i)abc"}, "condition": "s"}), {"C": "ABC"})


def test_null_means_field_absent():
    r = rule({"s": {"A": None}, "condition": "s"})
    assert matches(r, {"B": 1})
    assert not matches(r, {"A": "x"})


def test_numbers_compare_as_strings():
    assert matches(rule({"s": {"EventID": 4769}, "condition": "s"}), {"EventID": 4769})
    assert matches(rule({"s": {"EventID": 4769}, "condition": "s"}), {"EventID": "4769"})


def test_keywords_search_all_values():
    r = rule({"kw": ["mimikatz"], "condition": "kw"})
    assert matches(r, {"CommandLine": "run Mimikatz.exe"})
    assert not matches(r, {"CommandLine": "notepad"})


def test_condition_precedence_and_parentheses():
    d = {"a": {"X": 1}, "b": {"Y": 1}, "c": {"Z": 1}}
    # not > and > or
    assert matches(rule({**d, "condition": "a or b and c"}), {"X": 1})
    assert not matches(rule({**d, "condition": "(a or b) and c"}), {"X": 1})
    assert matches(rule({**d, "condition": "a and not b"}), {"X": 1, "Y": 2})


def test_quantifiers_with_wildcards_and_them():
    d = {"sel_a": {"X": 1}, "sel_b": {"Y": 1}, "filter_x": {"Z": 1}}
    assert matches(rule({**d, "condition": "1 of sel_*"}), {"Y": 1})
    assert not matches(rule({**d, "condition": "all of sel_*"}), {"Y": 1})
    assert not matches(rule({**d, "condition": "1 of sel_* and not 1 of filter_*"}), {"Y": 1, "Z": 1})
    assert matches(rule({**d, "condition": "all of them"}), {"X": 1, "Y": 1, "Z": 1})


def test_errors_are_loud():
    with pytest.raises(SigmaEvalError):
        matches(rule({"s": {"A|base64offset": "x"}, "condition": "s"}), {"A": "x"})
    with pytest.raises(SigmaEvalError):
        matches(rule({"s": {"A": "x"}, "condition": "s and missing"}), {"A": "x"})
    with pytest.raises(SigmaEvalError):
        matches(rule({"s": {"A": "x"}, "condition": "(s"}), {"A": "x"})
