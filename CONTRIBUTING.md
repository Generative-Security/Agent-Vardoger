# Contributing to Agent Vardøger

We welcome contributions, especially detection signatures that improve security for the entire community.

## Signature Contributions

The most impactful way to contribute is by submitting new detection patterns. We accept:

- **Regex signatures** for new attack patterns you've observed in the wild
- **Hash lookups** for known-malicious prompts
- **Detection policy rules** for term-combination patterns
- **False-positive corrections** that reduce over-detection on benign prompts

### Signature Submission Process

1. Fork the repository and create a branch: `git checkout -b sig/your-pattern-name`
2. Add your pattern to the appropriate file in `signatures/community/`
3. Include a test case in `tests/signatures/` that demonstrates the pattern matching a malicious prompt AND not matching a benign variant
4. Run the validation suite: `make test-signatures`
5. Submit a pull request with:
   - Description of the attack this pattern detects
   - Example malicious prompt (can be redacted if sensitive)
   - Example benign prompt that should NOT match
   - Source/reference if from a public disclosure

### Signature Quality Requirements

All submitted patterns must pass:

- **ReDoS screening:** No catastrophic backtracking risk (automated check in CI)
- **False-positive suite:** Must not flag the benign prompt test corpus
- **Regex compilation:** Must be valid Python `re` syntax
- **Minimum specificity:** Must not match on single common English words

### Pattern Format

```json
{
  "id": "sig-community-001",
  "severity": "high",
  "category": "prompt_injection",
  "pattern": "(?i)your\\s+regex\\s+here",
  "description": "Detects XYZ attack variant",
  "author": "your-github-handle",
  "references": ["https://example.com/disclosure"]
}
```

## Code Contributions

For changes to the detection engine, platform adapters, or control plane:

1. Open an issue describing the change before writing code
2. Follow existing code style (Python 3.12+, type hints, `ruff` formatting)
3. Include tests for new functionality
4. Ensure `make test` passes before submitting

## Licensing of Contributions

Agent Vardøger's open source release is licensed under the [GNU Affero General Public License v3.0](LICENSE). Contributions are accepted under that license: everyone who receives the open source release receives your contribution under the AGPL.

To contribute you must also sign the [Contributor License Agreement (CLA)](CLA.md). **You keep the copyright in your contribution.** The CLA also gives Generative Security the right to use your contribution in its commercial and hosted offerings, such as the managed service, a premium edition, and premium signature content, under license terms other than the AGPL. The CLA covers code, detection signatures, and documentation. In return, Generative Security commits to keep distributing your contribution under an OSI-approved open source license.

**Outside pull requests are only merged after the contributor has signed the CLA.** How to sign: you sign once. On your first pull request, post a comment containing exactly `I have read the CLA and agree`. That comment, made from your GitHub account, is your dated signature, and we keep a record of it, so please don't edit or delete it. If you are contributing as part of your job, your employer may need to sign as a corporation first; see section 9 of the CLA. We don't accept patches sent outside GitHub pull requests.

## Reporting Vulnerabilities

If you discover a security vulnerability in Agent Vardøger itself, please report it privately via GitHub Security Advisories rather than opening a public issue.

## Code of Conduct

Be respectful, constructive, and focused on improving AI agent security for everyone.
