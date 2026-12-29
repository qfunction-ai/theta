"""The image ships no default database password.

The Dockerfile's runtime environment must not carry a database password
entry: the credential belongs to the setup container, which makes one
and keeps it in the secrets.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def test_the_dockerfile_carries_no_database_password_entry():
    text = (REPO / "Dockerfile").read_text()
    assert "POSTGRES_PASSWORD" not in text, (
        "the Dockerfile still mentions the database password variable; "
        "the runtime environment must not carry a default"
    )


def test_the_compose_file_names_the_file_of_the_password_and_not_a_value():
    """The product's file gives the name of the file that holds the
    password; the value itself is in the secrets of the setup."""
    text = (REPO / "deploy" / "compose.yaml").read_text()
    assert "POSTGRES_PASSWORD_FILE" in text, "the database needs the file of its password"
    for line in text.splitlines():
        if "POSTGRES_PASSWORD" in line and "POSTGRES_PASSWORD_FILE" not in line:
            raise AssertionError(f"the password itself is in the product's file: {line}")
