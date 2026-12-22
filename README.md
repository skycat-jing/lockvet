# lockvet

Static audit for `pip` requirements files. It reads what your requirements files
declare, points out the supply-chain risks that a reviewer would otherwise have
to spot by hand, and exits non-zero so CI can gate on it.

No network access, no package installation, no import of the packages being
audited. Standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `extra-index-url` | high | A second index is configured. pip may resolve a same-named package from it, which is the dependency-confusion setup. |
| `insecure-index-url` | high | `--index-url` is not served over HTTPS. |
| `insecure-find-links` | medium | `--find-links` points at a non-HTTPS location. |
| `trusted-host` | medium | TLS verification is disabled for a host, so a tampered download is not detected. |
| `deprecated-index-host` | low | The index host is `pypi.python.org` or `test.pypi.org`. |
| `unpinned-requirement` | medium | The requirement is not pinned to one exact version. `==2.*`, `~=`, `>=` and a bare name all count as unpinned. |
| `direct-url` | medium / low | The requirement installs from a URL, VCS checkout or local path instead of an index release. Editable installs are reported as low. |
| `require-hashes-missing` | high | `--require-hashes` is set but a requirement carries no `--hash`, so pip will refuse the install. |
| `partial-hashes` | low | Some requirements have hashes and some do not. |
| `no-hashes` | low | No requirement carries a hash at all. |
| `duplicate-requirement` | low | The same package is listed twice with the same specifier. |
| `conflicting-requirement` | medium | The same package is listed twice with different specifiers. |
| `pin-drift` | medium | The same package is pinned to different versions in two files of the scanned set. |
| `extras-all` | low | A dependency pulls `[all]`, i.e. every optional dependency. |

Names are compared after normalising case, `_` and `.`, so `zope_interface`,
`Zope.Interface` and `zope-interface` are treated as one package.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m lockvet --help
```

## Usage

```console
$ lockvet                       # scan the current directory
$ lockvet requirements.txt      # one file
$ lockvet requirements.txt constraints.txt
$ lockvet services/api          # directory, finds requirements*.txt / *.in and constraints*.txt
$ lockvet . --format json
$ lockvet . --fail-on medium
```

A directory target is expanded with these patterns:

```
requirements*.txt
requirements*.in
constraints*.txt
*/requirements*.txt
*/requirements*.in
```

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`, so unpinned packages alone do not break a build.
- `--list-rules` — print every rule id and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file.

## Example

`examples/requirements.txt`:

```
--index-url https://pypi.org/simple
--extra-index-url https://packages.internal.example/simple

Django>=4.2
celery[all]==5.3.6
pydantic==2.*
internal-tools @ https://artifacts.example.com/internal-tools-1.2.0.tar.gz
-e .
```

`examples/requirements-dev.txt`:

```
Django==4.2.11
pytest==8.2.0
pytest==8.1.1
```

```console
$ PYTHONPATH=src python3 -m lockvet examples
```

```

examples/requirements.txt
  HIGH examples/requirements.txt:2  extra-index-url
       extra-index-url adds a second source for every requirement; pip may take a same-named package from it (dependency confusion)
  MED  examples/requirements.txt:4  unpinned-requirement
       Django is not pinned to an exact version (specifier: >=4.2)
  MED  examples/requirements.txt:6  unpinned-requirement
       pydantic is not pinned to an exact version (specifier: ==2.*)
  MED  examples/requirements.txt:7  direct-url
       internal-tools installs from a direct URL or local path
  LOW  examples/requirements.txt:4  no-hashes
       no requirement carries a --hash; enable --require-hashes to verify downloaded artefacts
  LOW  examples/requirements.txt:5  extras-all
       celery[all] pulls every optional dependency, which usually means more attack surface than needed
  LOW  examples/requirements.txt:8  direct-url
       . editable install points at a working copy

examples/requirements-dev.txt
  MED  examples/requirements-dev.txt:3  conflicting-requirement
       pytest is listed twice with different specifiers ('==8.2.0' on line 2, '==8.1.1' here)
  LOW  examples/requirements-dev.txt:1  no-hashes
       no requirement carries a --hash; enable --require-hashes to verify downloaded artefacts

summary: 1 high, 4 medium, 4 low in 2 file(s)
```

Exit code for that run is `1` because of the `high` finding.

JSON output has the same information:

```console
$ PYTHONPATH=src python3 -m lockvet examples --format json | head -20
```

```json
{
  "files_scanned": 2,
  "summary": {
    "high": 1,
    "medium": 4,
    "low": 4
  },
  "findings": [
    {
      "rule": "extra-index-url",
      ...
```

## In CI

```yaml
- name: Audit requirements
  run: |
    pip install .
    lockvet . --fail-on high
```

## What it does not do

- It does not resolve the dependency graph. Transitive dependencies are only
  visible if they are written down in a file you point it at.
- It does not verify hashes, check indexes or query vulnerability databases.
  Pinning and hashing are reported as policy, not proven.
- It does not read `setup.py`, `pyproject.toml` or lockfiles from other
  ecosystems. `requirements.txt`-style files only.

## Layout

```
src/lockvet/
  model.py    Requirement, ParsedFile, Finding, Report
  parser.py   requirement syntax, line continuations, options, markers, hashes
  rules.py    the rule functions and the runner
  report.py   text and JSON rendering, exit codes
  cli.py      argument parsing and file discovery
tests/
  test_parser.py  test_rules.py  test_cli.py
```

## Development

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT. See `LICENSE`.
