# releasing

notes for putting matryoshka on pypi and cutting github
releases. nothing here happens on its own: publishing
waits for nocoe to say go, and the upload uses his pypi
account and token, which never go in this repo, in chat,
or in a command someone else runs for him.

## the name

the distribution name is `matryoshka-re`. plain
`matryoshka` is already taken on pypi, checked
2026-12-22:

```
$ curl -s -o /dev/null -w "%{http_code}\n" https://pypi.org/pypi/matryoshka/json
200
$ curl -s -o /dev/null -w "%{http_code}\n" https://pypi.org/pypi/matryoshka-re/json
404
```

404 means the name was free at check time. names get
taken, so re-run that curl right before the first upload
and stop if it stops saying 404. only the distribution
name changes: the import package and the command stay
`matryoshka`, so `pip install matryoshka-re` then
`matryoshka app.apk`, and `from matryoshka import analyze`
keeps working.

before building, `pyproject.toml` has to say
`name = "matryoshka-re"` under `[project]`. if it still
says `matryoshka`, the build is for somebody else's
project name and must not be uploaded.

## version bump checklist

the version lives in three places, bump all three or
none:

- `pyproject.toml`, `[project] version`
- `src/matryoshka/__init__.py`, `__version__`
- `.claude-plugin/plugin.json`, `"version"`

then run the tests and the two scripts that pin behaviour
down, because a release that breaks its own demo is a bad
look:

```
python3 -m unittest discover -s tests
python3 examples/vuln-demo/build_demo.py
python3 bench/false_positives.py
```

if the bench numbers moved, regenerate
`docs/benchmark.md` (`--markdown > docs/benchmark.md`)
and say why in the release notes. if the demo output
moved, `expected-output.txt` was rewritten by the script,
check the diff before committing it.

## build and check

```
python3 -m pip install --upgrade build twine
rm -rf dist/
python3 -m build
python3 -m twine check dist/*
```

`python -m build` should produce one sdist and one wheel
named `matryoshka_re-<version>` in `dist/`. `twine check`
validates the metadata and that the readme renders on
pypi. also sanity check the wheel actually installs and
runs somewhere clean before uploading anything:

```
python3 -m venv /tmp/matryoshka-check
/tmp/matryoshka-check/bin/pip install dist/*.whl
/tmp/matryoshka-check/bin/matryoshka --version
```

the version printed there is the version about to ship.
if it disagrees with the checklist above, stop.

## upload (nocoe only, after he says go)

```
python3 -m twine upload dist/*
```

twine asks for credentials. use a pypi api token scoped
to this project, entered at the prompt or through
`~/.pypirc` on nocoe's own machine. no token in the repo,
no token pasted into chat or an issue. a first upload
claims the name, which is why the 404 check above gets
re-run first.

worth doing once before the real thing: upload to
testpypi and install from there, same commands with
`--repository testpypi` on the upload and
`--index-url https://test.pypi.org/simple/` on the pip
install. testpypi names are separate, so this does not
claim the real name.

pypi does not allow re-uploading the same version, ever,
even after deleting it. a botched release means bumping
the version and shipping again, not fixing the files in
place.

## github release and the action tag

tag the release commit `v<version>` and create the github
release from that tag, attaching the wheel from `dist/`
so people can grab it without pypi. release notes: what
changed, bench numbers if they moved, blind spots if they
changed. plain words, same as the readme.

the github action in `action.yml` is used as
`nocoe-ohayo/matryoshka@v1`, so the floating `v1` tag has
to point at the latest 1.x-compatible release. move it
after each release that should be the default:

```
git tag -f v1 v<version>
git push -f origin v1
```

only move `v1` for releases that keep the action inputs
(`target`, `fail-on`, `args`) compatible. a breaking
input change means a `v2` tag and updating
`examples/github-action.yml`, not quietly moving `v1`
under people's workflows.
