"""The docs must list every authentication mode the template accepts.

DESIGN-DECISIONS.md said "three authentication modes" and that `none` was the only
mode that provisioned the open Lambda Function URL. There are four, `token` is the
default, and `token` uses the Function URL too. docs/architecture.md carried the
same error and was corrected separately; the same mistake in a second document is
the signal that prose is not enough.

The second claim is a security statement, not just a count: it told a reader that
a production stack has no public Function URL, when the default deployment does.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = REPO_ROOT / "infra" / "self-hosted.yaml"
DOCS = ["DESIGN-DECISIONS.md", "docs/architecture.md", "docs/configuration.md"]


class _Loader(yaml.SafeLoader):
    pass


for _tag in ("Ref", "Sub", "GetAtt", "If", "Or", "Not", "Equals", "And", "Join",
             "Select", "Split", "FindInMap", "ImportValue", "Base64", "Condition"):
    _Loader.add_constructor("!" + _tag, lambda loader, node: None)


def _modes() -> list[str]:
    template = yaml.load(TEMPLATE.read_text(encoding="utf-8"), Loader=_Loader)
    return list(template["Parameters"]["AuthMode"]["AllowedValues"])


def test_the_template_still_offers_the_modes_this_test_expects() -> None:
    """Without this, the test below could pass vacuously if the parameter moved."""
    assert {"none", "token", "cognito", "cognito+identity-center"} <= set(_modes())


def test_every_auth_mode_is_named_in_each_document() -> None:
    missing = []
    for relative in DOCS:
        text = (REPO_ROOT / relative).read_text(encoding="utf-8")
        for mode in _modes():
            if f"`{mode}`" not in text:
                missing.append((relative, mode))
    assert not missing, f"documents that do not name an auth mode the template accepts: {missing}"


def test_no_document_says_only_none_uses_the_function_url() -> None:
    """`token` -- the default -- is served over the Function URL as well."""
    stale = re.compile(r"only\*?\s+configuration\s+under\s+which\s+the\s+open\s+Lambda\s+Function\s+URL", re.I)
    offenders = [d for d in DOCS if stale.search((REPO_ROOT / d).read_text(encoding="utf-8"))]
    assert not offenders, f"still claims `none` is the only Function URL mode: {offenders}"
