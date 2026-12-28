"""Unit tests for py-gitleaks core primitives, allowlists, TOML loader, and file scanning."""

from __future__ import annotations

import base64
import re
from pathlib import Path
from urllib.parse import quote

import pytest

from py_gitleaks import (
    DEFAULT_CATALOG,
    PYTHON_REGEX_ADAPTER,
    AhoCorasick,
    CompiledAllowlist,
    CompiledCatalog,
    CompiledPattern,
    CompiledRegex,
    CompiledRule,
    ScannerConfig,
    create_scanner,
    exposure_kind_for_rule,
    extract_decoded_segments,
    load_config,
    load_toml_config,
    load_toml_config_text,
    redact,
    scan,
    scan_file,
    scan_files,
    shannon_entropy,
    translate_re2_to_python,
)
from py_gitleaks.allowlist import is_finding_allowed, is_path_allowed, prepare_allowlists
from py_gitleaks.types import flags_to_re_int

_SYN_GH_PAT = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
_SYN_AWS = "AKIA" + "Z7Q2M4N6P5R3X6T5"
_SYN_PEM = "\n".join([
    "-----BEGIN " + "RSA PRIVATE KEY-----",
    "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yQ9",
    "5kF8vQ2zL9wR3xT7mN1pB4cJ6dH8eG0fA2bC4dE6fG8hI0jK2lM4nO6pQ8rS0tU2",
    "-----END " + "RSA PRIVATE KEY-----",
])


def test_aho_corasick_finds_all_overlapping_unique_keywords() -> None:
    ac = AhoCorasick(["ghp_", "sk-", "bearer", "ear", "token"])
    found = ac.match_all_unique("authorization: bearer ghp_abc token")
    assert sorted(found) == [0, 2, 3, 4]
    assert ac.contains_any("plain text without keywords") is False
    assert ac.contains_any("contains a token here") is True
    assert AhoCorasick([]).match_all_unique("anything") == set()
    assert AhoCorasick([]).contains_any("anything") is False


@pytest.mark.parametrize("ascii_dfa", [False, True])
def test_keyword_transitions_preserve_overlaps_and_unicode(ascii_dfa: bool) -> None:
    automaton = AhoCorasick(["he", "she", "hers", "his"], ascii_dfa=ascii_dfa)
    for _ in range(3):
        assert automaton.match_all_unique("ushers é his") == {0, 1, 2, 3}
        assert automaton.match_all_unique("noise \u2603") == set()
        assert automaton.contains_any("ushers") is True
        assert automaton.contains_any("noise \u2603") is False
    unicode_patterns = AhoCorasick(["é", "his"], ascii_dfa=ascii_dfa)
    assert unicode_patterns.match_all_unique("é his") == {0, 1}


def test_shannon_entropy_matches_analytical_values() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert shannon_entropy("abababab") == pytest.approx(1.0, abs=1e-5)
    assert shannon_entropy("0123456789abcdef") == pytest.approx(4.0, abs=1e-5)


def test_translate_re2_to_python_handles_flags_posix_named_groups_and_anchors() -> None:
    leading_i = translate_re2_to_python(r"(?i)token_[a-z]{4}")
    assert leading_i.flags == "i"
    assert re.search(leading_i.source, "TOKEN_AbCd", flags_to_re_int(leading_i.flags))

    mid_i = translate_re2_to_python(r"\bPMAK-(?i)[a-f0-9]{8}")
    mid_re = re.compile(mid_i.source, flags_to_re_int(mid_i.flags))
    assert mid_re.search("PMAK-aB12cD34") is not None
    assert mid_re.search("pmak-aB12cD34") is None

    neg_i = translate_re2_to_python(r"(?i)pre_(?-i:Acc)_[a-z]{4}")
    neg_re = re.compile(neg_i.source, flags_to_re_int(neg_i.flags))
    assert neg_re.search("PRE_Acc_wXyZ") is not None
    assert neg_re.search("PRE_ACC_wXyZ") is None

    posix = translate_re2_to_python(r"\A(pat[[:alnum:]]{4})\z")
    posix_re = re.compile(posix.source, flags_to_re_int(posix.flags))
    assert posix_re.search("patA9b2") is not None
    assert posix_re.search("patA9b2\n") is None

    named = translate_re2_to_python(r"(?i)(?P<secret>abc\x2f[a-z]{2})")
    named_re = re.compile(named.source, flags_to_re_int(named.flags))
    m = named_re.search("ABC/xY")
    assert m is not None and m.group("secret") == "ABC/xY"

    multiline = translate_re2_to_python(r"(?m)^secret=([a-z0-9]{10,})$")
    assert "m" in multiline.flags
    ml_match = re.search(
        multiline.source,
        "first\nsecret=abcdefghij12\nlast\n",
        flags_to_re_int(multiline.flags),
    )
    assert ml_match is not None and ml_match.group(1) == "abcdefghij12"

    dotall = translate_re2_to_python(r"(?s)BEGIN.*END")
    assert "s" in dotall.flags
    assert re.search(dotall.source, "BEGIN\nmid\nEND", flags_to_re_int(dotall.flags)) is not None

    ungreedy = translate_re2_to_python(r"(?U)a.*b")
    ug_match = re.search(ungreedy.source, "a1b2b", flags_to_re_int(ungreedy.flags))
    assert ug_match is not None and ug_match.group(0) == "a1b"

    ungreedy_flip = translate_re2_to_python(r"(?U)a.*?b")
    ugf_match = re.search(ungreedy_flip.source, "a1b2b", flags_to_re_int(ungreedy_flip.flags))
    assert ugf_match is not None and ugf_match.group(0) == "a1b2b"

    combined_neg = translate_re2_to_python(r"(?i)abc(?s-i)DEF.GHI")
    cn_re = re.compile(combined_neg.source, flags_to_re_int(combined_neg.flags))
    assert cn_re.search("ABCDEF\nGHI") is not None
    assert cn_re.search("ABCdef\nGHI") is None

    combined_neg_is = translate_re2_to_python(r"(?i)abc(?-is)DEF.GHI")
    cnis_re = re.compile(combined_neg_is.source, flags_to_re_int(combined_neg_is.flags))
    assert cnis_re.search("ABCDEF\nGHI") is None
    assert cnis_re.search("ABCDEF_GHI") is not None

    neg_rbracket = translate_re2_to_python(r"(?i)[^]a](?-i)x")
    nrb_re = re.compile(neg_rbracket.source, flags_to_re_int(neg_rbracket.flags))
    assert nrb_re.search("bx") is not None
    assert nrb_re.search("]x") is None
    assert nrb_re.search("Ax") is None
    assert nrb_re.search("bX") is None

    # Unanchored '$' without (?m) must match only end-of-text (\Z), never before trailing '\n'.
    end_anchor = translate_re2_to_python(r"SECRET_[0-9]{8}$")
    end_re = re.compile(end_anchor.source, flags_to_re_int(end_anchor.flags))
    assert end_re.search("SECRET_12345678") is not None
    assert end_re.search("SECRET_12345678\n") is None

    # Cross-case ASCII ranges and hex letter escapes under manual case-insensitive mode.
    cross_range = translate_re2_to_python(r"(?i)[A-_]+(?-i)X")
    cr_re = re.compile(cross_range.source, flags_to_re_int(cross_range.flags))
    assert cr_re.search("abcX") is not None
    assert cr_re.search("_X") is not None
    assert cr_re.search("abcx") is None

    hex_ci = translate_re2_to_python(r"(?i)\x61[\x62-\x63](?-i)X")
    hex_re = re.compile(hex_ci.source, flags_to_re_int(hex_ci.flags))
    assert hex_re.search("ABX") is not None
    assert hex_re.search("acX") is not None
    assert hex_re.search("acx") is None

    esc_range = translate_re2_to_python(r"(?i:[A-\]]+)X")
    er_re = re.compile(esc_range.source, flags_to_re_int(esc_range.flags))
    assert er_re.search("abcX") is not None
    assert er_re.search("]X") is not None
    assert er_re.search("abcx") is None

    named_esc = translate_re2_to_python(r"(?i)\N{LATIN SMALL LETTER A}(?-i)X")
    ne_re = re.compile(named_esc.source, flags_to_re_int(named_esc.flags))
    assert ne_re.search("AX") is not None
    assert ne_re.search("aX") is not None
    assert ne_re.search("Ax") is None



def test_allowlist_or_and_paths_regex_target_and_stopwords() -> None:
    and_al = prepare_allowlists(
        [
            CompiledAllowlist(
                condition="AND",
                regex_target="line",
                paths=(CompiledPattern(r"\.env\.example$"),),
                regexes=(CompiledPattern(r"#\s*demo"),),
            )
        ],
        PYTHON_REGEX_ADAPTER,
    )
    # AND allowlist with content checks does not short-circuit on path alone.
    assert is_path_allowed("app/.env.example", and_al) is False
    assert (
        is_finding_allowed(
            file_path="app/.env.example",
            secret="abc",
            match="KEY=abc",
            line="KEY=abc # demo",
            allowlists=and_al,
        )
        is True
    )
    assert (
        is_finding_allowed(
            file_path="app/.env.example",
            secret="abc",
            match="KEY=abc",
            line="KEY=abc # prod",
            allowlists=and_al,
        )
        is False
    )

    match_target_al = prepare_allowlists(
        [
            CompiledAllowlist(
                condition="OR",
                regex_target="match",
                regexes=(CompiledPattern(r"^safe_prefix="),),
                stopwords=("example",),
            )
        ],
        PYTHON_REGEX_ADAPTER,
    )
    assert (
        is_finding_allowed(
            file_path=None,
            secret="Xy9zK4mP",
            match="safe_prefix=Xy9zK4mP",
            line="safe_prefix=Xy9zK4mP",
            allowlists=match_target_al,
        )
        is True
    )
    assert (
        is_finding_allowed(
            file_path=None,
            secret="my_Example_value",
            match="other=my_Example_value",
            line="other=my_Example_value",
            allowlists=match_target_al,
        )
        is True
    )


def test_extract_decoded_segments_base64_and_percent() -> None:
    b64 = base64.b64encode(f"token={_SYN_GH_PAT}".encode()).decode("ascii")
    segs = extract_decoded_segments(f"payload={b64} done")
    assert any(
        s.kind == "base64" and _SYN_GH_PAT in s.decoded and s.orig_start == 8
        for s in segs
    )

    pct = quote(f"token={_SYN_GH_PAT}", safe="")
    pct_segs = extract_decoded_segments(f"https://example.test/?q={pct}")
    # Upstream decodes only the escaped range, not the entire surrounding URL.
    reconstructed = f"https://example.test/?q={pct}"
    for segment in reversed(pct_segs):
        reconstructed = (
            reconstructed[:segment.orig_start] + segment.decoded + reconstructed[segment.orig_end:]
        )
    assert reconstructed == f"https://example.test/?q=token={_SYN_GH_PAT}"


def test_redact_preserves_syntax_and_handles_base64_and_callable() -> None:
    direct = redact(f'export GH_TOKEN="{_SYN_GH_PAT}"')
    assert direct.redacted is True
    assert direct.text == 'export GH_TOKEN="[REDACTED]"'
    assert len(direct.findings) == 1
    assert direct.findings[0].rule_id == "github-pat"

    custom_repl = redact(
        f'export GH_TOKEN="{_SYN_GH_PAT}"',
        replacement=lambda f: f"<{f.rule_id}>",
    )
    assert custom_repl.text == 'export GH_TOKEN="<github-pat>"'

    b64 = base64.b64encode(f"export GH_TOKEN={_SYN_GH_PAT}".encode()).decode("ascii")
    encoded = redact(f"blob={b64}")
    assert encoded.redacted is True
    assert encoded.text == "blob=[REDACTED]"
    assert encoded.findings[0].decoded_from == "base64"

    clean = redact("plain text with no secrets")
    assert clean.redacted is False
    assert clean.findings == ()
    assert clean.text == "plain text with no secrets"


def test_finding_fields_crlf_multiline_and_redacted_serialization() -> None:
    text = f"line1\r\nexport GH={_SYN_GH_PAT}\r\n{_SYN_PEM}\r\n"
    findings = scan(text, file_path="src/demo.sh")
    by_rule = {f.rule_id: f for f in findings}

    gh = by_rule["github-pat"]
    assert gh.start_line == 2
    assert gh.end_line == 2
    assert gh.start_column == 12
    assert gh.end_column == 51
    assert gh.secret == _SYN_GH_PAT
    assert gh.file_path == "src/demo.sh"
    assert gh.fingerprint == "src/demo.sh:github-pat:2"
    assert gh.description != ""
    assert gh.entropy > 3.0

    # Default serialization must redact secret & match.
    redacted_dict = gh.to_gitleaks_dict()
    assert redacted_dict["RuleID"] == "github-pat"
    assert redacted_dict["StartLine"] == 2
    assert redacted_dict["Secret"] == "REDACTED"
    assert _SYN_GH_PAT not in redacted_dict["Match"]

    raw_dict = gh.to_gitleaks_dict(redact=False)
    assert raw_dict["Secret"] == _SYN_GH_PAT

    pem = by_rule["private-key"]
    assert pem.start_line == 3
    assert pem.end_line == 6
    assert pem.exposure_kind == "pem_key"


def test_gitleaks_allow_and_filter_finding_and_allowlist_regexes() -> None:
    line = f"token = {_SYN_GH_PAT} # gitleaks:allow"
    assert scan(line) == []
    assert len(scan(line, ignore_gitleaks_allow=True)) == 1

    local_curl = "curl -u admin:LocalDevPass99 http://127.0.0.1:8123/ping"
    assert any(f.rule_id == "curl-auth-user" for f in scan(local_curl))

    scanner = create_scanner(
        filter_finding=lambda f: not (
            f.rule_id == "curl-auth-user"
            and ("127.0.0.1" in f.line or "localhost" in f.line)
        )
    )
    assert scanner.scan(local_curl) == []

    al_scanner = create_scanner(allowlist_regexes=[re.compile(r"^ghp_A1b2")])
    assert al_scanner.scan(f"TOKEN={_SYN_GH_PAT}") == []


def test_vendor_over_generic_deduplication() -> None:
    findings = scan(f'api_key = "{_SYN_GH_PAT}"\n')
    rule_ids = [f.rule_id for f in findings]
    assert "github-pat" in rule_ids
    assert "generic-api-key" not in rule_ids


def test_pluggable_regex_adapter_is_honored() -> None:
    compile_count = 0

    class CountingAdapter:
        def compile(self, source: str, flags: str = "") -> CompiledRegex:
            nonlocal compile_count
            compile_count += 1
            return PYTHON_REGEX_ADAPTER.compile(source, flags)

    custom = create_scanner(ScannerConfig(regex_adapter=CountingAdapter()))
    assert compile_count >= len(DEFAULT_CATALOG.rules)
    assert len(custom.scan(_SYN_GH_PAT)) == 1


def test_custom_toml_extend_use_default_override_and_disable(tmp_path: Path) -> None:
    toml_path = tmp_path / "custom.toml"
    toml_path.write_text(
        """
title = "Test Extended Config"

[extend]
useDefault = true
disabledRules = ["github-pat"]

[[rules]]
id = "acme-token"
description = "Acme Internal Token"
regex = '''acme_[A-Za-z0-9]{20}'''
keywords = ["acme_"]
entropy = 3.0

[rules.allowlist]
regexes = ['''acme_placeholder''']
""",
        encoding="utf-8",
    )

    catalog = load_toml_config(toml_path)
    assert load_config(toml_path).config_sha256 == catalog.config_sha256
    scanner = create_scanner(config_path=toml_path)

    # Disabled default rule does not fire; other defaults still work.
    assert scanner.scan(f"GH={_SYN_GH_PAT}") == []
    assert [f.rule_id for f in scanner.scan(f"AWS={_SYN_AWS}")] == ["aws-access-token"]

    # Custom rule fires on high-entropy token and respects allowlist.
    acme_tok = "acme_" + "K9mP2xL7qR4vT8wZ1bN5"
    assert [f.rule_id for f in scanner.scan(f"TOK={acme_tok}")] == ["acme-token"]
    assert scanner.scan("TOK=acme_placeholder123456") == []

    # Standalone (useDefault = false) loads only custom rules.
    standalone = load_toml_config_text(
        """
[[rules]]
id = "only-rule"
description = "Only Rule"
regex = '''ONLY_[A-Z0-9]{12}'''
keywords = ["only_"]
"""
    )
    assert len(standalone.rules) == 1
    assert standalone.rules[0].id == "only-rule"


def test_scan_file_and_scan_files_binary_and_path_only(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    text_file = src_dir / "secrets.py"
    text_file.write_text(f'TOKEN = "{_SYN_GH_PAT}"\n', encoding="utf-8")

    bin_file = src_dir / "image.bin"
    bin_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00" + _SYN_GH_PAT.encode("ascii"))

    # Binary pkcs12 file should still trigger path-only pkcs12-file rule.
    pfx_file = src_dir / ("bundle" + ".pfx")
    pfx_file.write_bytes(b"\x30\x82\x00\x01binary\x00data")

    single = scan_file(text_file, display_path="src/secrets.py")
    assert len(single) == 1
    assert single[0].file_path == "src/secrets.py"
    assert single[0].rule_id == "github-pat"

    assert scan_file(bin_file) == []
    assert scan_file(tmp_path / "missing.txt") == []

    all_findings = scan_files([text_file, bin_file, pfx_file], root=tmp_path)
    by_path_rule = {(f.file_path, f.rule_id) for f in all_findings}
    assert by_path_rule == {
        ("src/secrets.py", "github-pat"),
        ("src/bundle.pfx", "pkcs12-file"),
    }


def test_text_size_limits_never_silently_drop_late_secrets() -> None:
    scanner = create_scanner(enable_rules=("github-pat",))
    text = " " * 260_000 + _SYN_GH_PAT
    findings = scanner.scan(text)
    assert [(f.secret, f.secret_start) for f in findings] == [(_SYN_GH_PAT, 260_000)]
    with pytest.raises(ValueError, match="max_input_chars"):
        scanner.scan(text, max_input_chars=256_000)
    assert scanner.scan(text, max_input_chars=len(text))[0].secret == _SYN_GH_PAT


def test_exposure_kind_for_rule() -> None:
    assert exposure_kind_for_rule("private-key") == "pem_key"
    assert exposure_kind_for_rule("jwt") == "jwt"
    assert exposure_kind_for_rule("jwt-base64") == "jwt"
    assert exposure_kind_for_rule("bearer-auth-token") == "auth_header"
    assert exposure_kind_for_rule("custom-bearer-secret") == "auth_header"
    assert exposure_kind_for_rule("custom-auth-header") == "auth_header"
    assert exposure_kind_for_rule("curl-auth-header") == "auth_header"
    assert exposure_kind_for_rule("curl-auth-user") == "cli_basic_auth"
    assert exposure_kind_for_rule("basic-auth-credentials") == "cli_basic_auth"
    assert exposure_kind_for_rule("generic-api-key") == "kv_secret"
    assert exposure_kind_for_rule("secret-keyword") == "kv_secret"
    assert exposure_kind_for_rule("hashicorp-tf-password") == "kv_secret"
    assert exposure_kind_for_rule("github-pat") == "prefixed_key"
    assert exposure_kind_for_rule("aws-access-token") == "prefixed_key"


def test_custom_catalog_empty_rules_safe() -> None:
    empty = CompiledCatalog(
        gitleaks_version="8.30.1",
        config_sha256="empty",
        global_allowlists=(),
        rules=(
            CompiledRule(
                id="no-kw-rule",
                description="Rule with no keywords",
                regex=CompiledPattern(r"RAW_SECRET_[0-9]{8}"),
                keywords=(),
            ),
        ),
    )
    scanner = create_scanner(catalog=empty)
    assert [f.rule_id for f in scanner.scan("x = RAW_SECRET_12345678")] == ["no-kw-rule"]


def test_top_level_scan_uses_default_catalog_regardless_of_cwd_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import py_gitleaks.engine as engine_mod

    (tmp_path / ".gitleaks.toml").write_text(
        '[[rules]]\nid="cwd-only"\nregex="CWD_ONLY_TOKEN_[0-9]+"\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(engine_mod, "_default_scanner", None)

    assert [f.rule_id for f in scan(f"GH={_SYN_GH_PAT}")] == ["github-pat"]
    assert scan("CWD_ONLY_TOKEN_123456") == []
    assert [f.rule_id for f in create_scanner().scan("CWD_ONLY_TOKEN_123456")] == ["cwd-only"]


def test_leading_newline_match_offsets_line_and_allowlists() -> None:
    az_secret = "abc8Q~1234567890abcdefghijklmnopqrstuv"

    # Line 1 gitleaks:allow must not bleed into line 2's secret.
    allow_l1 = f"hello # gitleaks:allow\n{az_secret}\nworld"
    findings = scan(allow_l1, decode_depth=0)
    assert [(f.rule_id, f.start_line) for f in findings] == [("azure-ad-client-secret", 2)]
    assert "hello" not in findings[0].line
    assert allow_l1[findings[0].start_offset : findings[0].end_offset] == az_secret

    # Line 2 gitleaks:allow still suppresses line 2's secret.
    assert scan(f"hello\n{az_secret} # gitleaks:allow\nworld", decode_depth=0) == []

    # Line 1 regexTarget="line" allowlist must not suppress line 2's secret.
    catalog = load_toml_config_text(
        '[extend]\nuseDefault = true\n'
        '[[allowlists]]\nregexTarget = "line"\nregexes = ["Sec-WebSocket-Key"]\n'
    )
    scanner = create_scanner(catalog=catalog, decode_depth=0)
    assert len(scanner.scan(f"Sec-WebSocket-Key: foo\n{az_secret}\n")) == 1
    assert scanner.scan(f"hello\n{az_secret} Sec-WebSocket-Key\n") == []

    # Redaction replaces only the secret span without touching preceding newline.
    plain = f"hello\n{az_secret}\nworld"
    redacted = redact(plain, decode_depth=0)
    assert redacted.text == "hello\n[REDACTED]\nworld"


def test_custom_rule_override_hoisting_and_curl_fallback() -> None:
    custom_generic = load_toml_config_text(
        '[[rules]]\nid = "generic-api-key"\ndescription = "Custom generic"\n'
        'regex = \'\'\'(?i)[\\w.-]{0,50}?(?:access|auth|mysecret)[\\s=]+([a-z0-9]{12,})\'\'\'\n'
        'secretGroup = 1\n'
    )
    gen_findings = create_scanner(catalog=custom_generic, decode_depth=0).scan(
        "mysecret=abcdefghij1234\n"
    )
    assert [(f.rule_id, f.secret) for f in gen_findings] == [("generic-api-key", "abcdefghij1234")]

    top_alt = load_toml_config_text(
        '[[rules]]\nid = "top-alt"\ndescription = "Top alt"\n'
        'regex = \'\'\'(?i)[\\w.-]{0,50}?foo=([a-z0-9]{10,})|bar=([a-z0-9]{10,})\'\'\'\n'
    )
    assert top_alt.rules[0].leading_prefix_max == 0
    alt_findings = create_scanner(catalog=top_alt, decode_depth=0).scan(
        "prefix_bar=abcdefghij12\n"
    )
    assert [(f.match, f.start_column) for f in alt_findings] == [("bar=abcdefghij12", 8)]

    custom_curl = load_toml_config_text(
        '[[rules]]\nid = "curl-auth-header"\ndescription = "Custom curl header"\n'
        'regex = \'\'\'\\bcurl\\b(?:.*?|.*?(?:[\\r\\n]{1,2}.*?){1,5})\\s+Bearer\\s+([A-Za-z0-9]{16,})\'\'\'\n'
        'secretGroup = 1\n'
        '[[rules]]\nid = "curl-auth-user"\ndescription = "Custom curl user"\n'
        'regex = \'\'\'(?:)(?:)\\bcurl\\b\\s+token=([A-Za-z0-9]{16,})\'\'\'\n'
        'secretGroup = 1\n'
    )
    curl_findings = create_scanner(catalog=custom_curl, decode_depth=0).scan(
        "curl -v Bearer AbCdEfGh12345678\ncurl token=ZyXwVuTs87654321\n"
    )
    assert {f.rule_id for f in curl_findings} == {"curl-auth-header", "curl-auth-user"}

    # Custom curl overrides with top-level alternation or non-ASCII literals/ranges fall back safely.
    curl_edge = load_toml_config_text(
        '[[rules]]\nid = "curl-auth-header"\ndescription = "Curl alt"\n'
        'regex = \'\'\'\\bcurl\\b(?:.*?|.*?(?:[\\r\\n]{1,2}.*?){1,5})[ \\t\\n\\r](?:-H)\\s+"Bearer\\s+([A-Za-z0-9]{16,})"|ALT_SECRET_([A-Za-z0-9]{16,})\'\'\'\n'
        '[[rules]]\nid = "curl-auth-user"\ndescription = "Curl non-ASCII"\n'
        'regex = \'\'\'\\bcurl\\b(?:.*|.*(?:[\\r\\n]{1,2}.*){1,5})[ \\t\\n\\r](?:-u)\\s+"[à-ÿ]:([A-Za-z0-9]{16,})"\'\'\'\n'
        'secretGroup = 1\n'
    )
    edge_findings = create_scanner(catalog=curl_edge, decode_depth=0).scan(
        'ALT_SECRET_AbCdEfGh12345678\ncurl -u "é:ZyXwVuTs87654321"\n'
    )
    assert {f.rule_id for f in edge_findings} == {"curl-auth-header", "curl-auth-user"}

    # Captured leading/trailing newlines in a secret group follow upstream trimmed re-extraction.
    nl_group = load_toml_config_text(
        '[[rules]]\nid = "nl-group"\ndescription = "Captured newlines"\n'
        'regex = \'\'\'(\\nSECRET_[0-9]{8}\\n)\'\'\'\nsecretGroup = 1\n'
    )
    nl_findings = create_scanner(catalog=nl_group, decode_depth=0).scan(
        "head\nSECRET_12345678\ntail"
    )
    assert [(f.match, f.secret) for f in nl_findings] == [("SECRET_12345678", "SECRET_12345678")]

    # Hoisted prefix extension must not mask trailing newline trimming during secret extraction.
    hoist_nl = load_toml_config_text(
        '[[rules]]\nid = "hoist-nl"\ndescription = "Hoisted prefix + trailing newline"\n'
        'regex = \'\'\'(?i)[\\w.-]{0,50}?token=(SYNTH_[A-Z0-9]{8}\\n)\'\'\'\nsecretGroup = 1\n'
    )
    hoist_nl_findings = create_scanner(catalog=hoist_nl, decode_depth=0).scan(
        "my_prefix_token=SYNTH_12345678\nnext"
    )
    assert [(f.match, f.secret) for f in hoist_nl_findings] == [
        ("my_prefix_token=SYNTH_12345678", "my_prefix_token=SYNTH_12345678")
    ]
