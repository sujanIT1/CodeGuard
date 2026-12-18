from app.schemas.finding import Category, Confidence, Severity
from engine.detectors.security.hardcoded_secrets import HardcodedSecretsDetector


def run(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    return HardcodedSecretsDetector().run(tmp_path, ["a.py"])


def lines_of(findings):
    return sorted(f.line_start for f in findings)


def test_password_assignment_is_found(tmp_path):
    findings = run(tmp_path, 'password = "hunter2hunter2"\n')
    assert len(findings) == 1
    f = findings[0]
    assert f.category == Category.security
    assert f.severity == Severity.high
    assert f.confidence == Confidence.likely
    assert f.detection_method == "ast_rule"
    assert f.message.startswith("hardcoded-secret:")
    assert f.line_start == 1


def test_secret_value_is_never_stored(tmp_path):
    findings = run(tmp_path, 'password = "hunter2hunter2"\n')
    f = findings[0]
    assert "hunter2hunter2" not in f.snippet
    assert "hunter2hunter2" not in f.message
    assert f.snippet == 'password = "****"'


def test_attribute_annotation_subscript_keyword_and_dict(tmp_path):
    code = (
        'self.api_key = "sk_live_abcdef123456"\n'          # 1 attribute
        'DB_PASSWORD: str = "abc123456"\n'                 # 2 annotated
        'config["secret_key"] = "q9w8e7r6t5y4"\n'          # 3 subscript
        'connect(host="db", password="abc12345")\n'        # 4 keyword
        'SETTINGS = {"PASSWORD": "zz-top-1234"}\n'         # 5 dict
    )
    assert lines_of(run(tmp_path, code)) == [1, 2, 3, 4, 5]


def test_camel_case_names_are_recognised(tmp_path):
    code = 'apiKey = "abcd1234efgh"\naccessToken = "tok_12345678"\n'
    assert lines_of(run(tmp_path, code)) == [1, 2]


def test_known_secret_formats_are_found_by_value(tmp_path):
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    gh = "ghp_" + "a" * 36
    pem = "-----BEGIN " + "RSA PRIVATE KEY-----"
    code = f'x = "{aws}"\ny = "{gh}"\nz = "{pem}"\n'
    findings = run(tmp_path, code)
    assert lines_of(findings) == [1, 2, 3]
    assert all(f.message.startswith("secret-format:") for f in findings)
    assert aws not in findings[0].snippet


def test_one_finding_when_name_and_format_both_match(tmp_path):
    aws = "AKIA" + "IOSFODNN7EXAMPLE"
    findings = run(tmp_path, f'aws_secret = "{aws}"\n')
    assert len(findings) == 1


def test_safe_lookalikes_are_ignored(tmp_path):
    code = (
        'import os\n'
        'password = os.environ["PASSWORD"]\n'
        'password = ""\n'
        'token_type = "bearer"\n'
        'TOKEN_URL = "https://example.com/token"\n'
        'password_field = "password"\n'
        'API_KEY_NAME = "API_KEY"\n'
        'password = "<your-password>"\n'
        'password = "${DB_PASSWORD}"\n'
        'password = "********"\n'
        'password = "password"\n'
        'max_tokens = 100\n'
        'secretary = "Maria Gonzalez"\n'
        'password_prompt = "Enter your password now"\n'
        'username = "admin"\n'
        'key = "abcdef123456"\n'
    )
    assert run(tmp_path, code) == []


def test_invalid_and_missing_files_are_skipped(tmp_path):
    (tmp_path / "bad.py").write_text("password = (\n")
    findings = HardcodedSecretsDetector().run(tmp_path, ["bad.py", "missing.py"])
    assert findings == []


def test_multiline_string_snippet_is_masked(tmp_path):
    code = 'password = """line1\nline2-secret"""\n'
    f = run(tmp_path, code)[0]
    assert "secret" not in f.snippet
    assert f.line_start == 1 and f.line_end == 2