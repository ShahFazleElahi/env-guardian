# Env Guardian

Redacted, read-only secret and environment exposure scanner for local source trees and CI.

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![License MIT](https://img.shields.io/badge/License-MIT-green)

## Quick start

Python 3.10+; standard library only. Clone or extract the repository, then run from its root.

```bash
python3 guardian.py /path/to/project
python3 guardian.py . > report.json
```

## Scope and limitations

Scans current UTF-8 files up to 1 MiB, including local environment files, but skips symlinks, common build/vendor folders and binary content. It reports only relative file, line and rule; review filenames before sharing. Exit 1 means findings, not confirmed leaks. Regex heuristics may miss secrets or flag synthetic strings. No Git history scanning, credential verification or automatic remediation. Rotate exposed credentials; removing them from a file alone is insufficient.



## Development

```bash
python3 -m unittest discover -s tests -v
```



## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Please do not publish real credentials, customer data or sensitive reports in issues.

## License

MIT — see [LICENSE](LICENSE).
