# path-traps

The script worked on the laptop it was written on. It read
`/Users/alice/project/data.csv`, opened `"config.yaml"` assuming
the working directory was the project root, and checked
`name.endswith(".txt")` for the uploads. Then it ran in CI,
under cron, on Windows, or as a different user, and every one of
those quiet assumptions turned into a file-not-found -- or
worse, the wrong file. `os.path.join("/srv/app", "/etc/passwd")`
is `/etc/passwd`, because an absolute segment discards
everything before it. `Path("~/notes.txt")` looks for a
directory literally named `~`, because the shell expands tildes
and Python does not. `archive_path.suffix == ".tar.gz"` is
never True, because `.suffix` is only the final extension.
None of this raises at the point of the mistake. Paths are
strings with structure and operating-system rules attached,
and treating them as plain strings -- concatenating,
prefix-checking, splitting on `/` -- is where these bugs live.

path-traps parses Python source with the standard library `ast`
module and flags the shapes that produce those bugs, explaining
in plain English what actually happens to the path and what to
do instead -- usually `pathlib`, anchoring to
`Path(__file__).resolve().parent`, `resolve()` plus
`is_relative_to` instead of string prefixes, and
`.suffix.lower()` instead of `endswith`. Point it at files, a
directory, or stdin. Standard-library Python 3.9+, no
dependencies, and it never imports or executes the code it
scans.

It is a focused trap-finder, not a type checker, a linter, or
a security audit. It does not know your types or where your
values came from; it knows names and literal shapes. A variable
called `user_filename` gets traversal rules, a variable called
`x` mostly does not, and `print("/Users/alice/...")` is left
alone because printing a path is not using one.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/path-traps
path-traps script.py
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/path-traps
cd path-traps
python3 -m path_traps script.py
```

## What it looks like

There's a deliberately trap-laden file-processing script in
`examples/`. Checking it (output trimmed) gives:

```console
$ path-traps examples/paths.py
examples/paths.py:19: warning hardcoded-home-path: '/Users/alice/project/data.csv' is one person's home directory: it exists only on that machine and that account, so the same code fails for every other user, in CI, and in a container -- anchor to Path(__file__).resolve().parent, Path.home(), or a config/environment value instead
...
examples/paths.py:28: error join-absolute-discards: os.path.join(..., '/etc/passwd'): an absolute segment discards everything before it, so the base directory is silently thrown away and the result is just '/etc/passwd' -- drop the leading separator if the segment was meant to be relative, or join deliberately and check the result stays under the base
...
examples/paths.py:38: error suffix-multi-dot: .suffix == '.tar.gz' can never be True: Path.suffix is only the final extension ('.gz' for 'archive.tar.gz'), the rest is in .stem -- compare ''.join(.suffixes) or check the full name with .name.endswith('.tar.gz')
...
examples/paths.py:47: warning glob-double-star-not-recursive: glob('src/**/*.py') without recursive=True: '**' behaves like a plain '*', matching one directory level, so nested files are silently missed -- pass recursive=True (or use Path.rglob, where '**' is always recursive)
...
examples/paths.py:61: warning path-prefix-check: string prefix check on paths: '/srv/app_evil'.startswith('/srv/app') is True, so a sibling directory with a matching prefix passes, and '..' or a symlink inside the base walks out without changing the string -- resolve() both paths and check Path.is_relative_to(base) (or os.path.commonpath) instead
...
path-traps: 1 file(s), 8 error(s), 18 warning(s), 1 info
```

## Usage

```bash
path-traps script.py                # one file
path-traps a.py b.py                # several
path-traps src/                     # a directory: *.py, recursively
path-traps - < script.py            # stdin
path-traps --format json script.py  # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error
trap was found, 2 for usage problems and unreadable files. That
makes it easy to drop into CI or a pre-commit hook. A file that
does not parse is reported as a `syntax-error` finding rather
than silently skipped. Directory scans skip `.git`,
`__pycache__`, virtualenvs, and similar junk.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `syntax-error` | error | The file does not parse, so nothing in it was scanned; reported instead of skipped |
| `join-absolute-discards` | error | `os.path.join(base, "/etc/passwd")`: an absolute segment discards everything before it, so the base is silently thrown away. Relative segments are left alone |
| `path-div-absolute` | error | `Path(base) / "/reports/today.txt"` and `joinpath("/...")`: same discard, pathlib spelling |
| `hardcoded-home-path` | warning | `/Users/alice/...`, `/home/alice/...`, `C:\Users\alice\...` used as paths: one person's account, missing everywhere else. Anchor to `__file__`, `Path.home()`, or config |
| `hardcoded-tmp-path` | warning | `/tmp/myapp.log` literals: predictable name another process can pre-create or symlink, no cleanup, may not exist elsewhere. Use `tempfile` |
| `windows-backslash-separator` | warning | `"config\\settings.yaml"`: on POSIX the backslash is a filename character, not a separator, and `\t`-style escapes make it worse. Use `/` or `Path(...) / ...` |
| `path-string-concat` | warning | `base_dir + "/" + filename` and `f"{base}/data/{name}"`: doubled or missing separators, wrong separator on Windows, no absolute-segment semantics. URL concatenation is left alone |
| `path-traversal-join` | warning | Joining `user_filename` / `uploaded_name` onto a base, or a literal `..` segment: `../../etc/passwd` and absolute values escape the base. `resolve()` and check `is_relative_to` |
| `relative-path-cwd` | warning | `open("data.csv")`, `Path("config.yaml").read_text()`, `pd.read_csv("data.csv")`: relative to the working directory, not the script, so cron/services/IDEs break it |
| `unexpanded-tilde-or-env` | error | `open("~/notes.txt")`, `Path("$HOME/...")` with no `expanduser`/`expandvars`: Python never expands these, so it looks for a directory literally named `~` |
| `argv0-script-dir` | warning | `os.path.dirname(sys.argv[0])`: argv[0] is however the program was invoked -- relative, a bare PATH name, `-c` -- not where the code lives. Use `Path(__file__).resolve().parent` |
| `suffix-endswith-case` | warning | `filename.endswith(".txt")`, `.suffix == ".txt"`, `filename == "README.md"`: uppercase extensions from Windows/cameras are missed, and case-insensitive filesystems disagree about names. Compare `.suffix.lower()`; `name.lower().endswith(...)` is left alone |
| `suffix-multi-dot` | error | `.suffix == ".tar.gz"` (never True, `.suffix` is just `.gz`) and `with_suffix(".tar.gz")` (ValueError). Use `''.join(.suffixes)` or `with_name` |
| `with-suffix-no-dot` | error | `with_suffix("bak")` raises ValueError: the suffix needs its dot (`".bak"`), or `""` to remove it |
| `glob-double-star-not-recursive` | warning | `glob.glob("src/**/*.py")` without `recursive=True`: `**` acts like `*` and nested files are silently missed. `Path.glob("**/...")` is fine as-is |
| `path-glob-absolute` | error | `Path(base).glob("/etc/*.conf")` raises NotImplementedError: pathlib patterns must be relative to the path they are called on |
| `unsorted-dir-listing` | warning | `os.listdir(d)[0]`, `list(path.iterdir())[0]`, indexing a listing variable: directory order is arbitrary and filesystem-dependent. `sorted(...)` first |
| `exists-then-open` | warning | `if os.path.exists(p): open(p)` and the `Path.exists()` spelling: the file can vanish or be symlink-swapped between check and use (TOCTOU), and `exists()` is False for a broken symlink. Try the operation, catch the exception |
| `mkdir-no-exist-ok` | warning | `Path.mkdir()` / `os.makedirs()` without `exist_ok=True`: FileExistsError on re-runs and racing workers; without `parents=True`, missing parents fail too |
| `destructive-path-variable` | warning / error | `shutil.rmtree(target_dir)`, `rmtree(user_path)` (error), `rmtree("/")`, deleting caller-supplied names: whatever the variable holds is deleted recursively, no undo. Resolve and verify it is inside the intended parent |
| `mktemp-race` | error | `tempfile.mktemp()` only invents a name without creating the file, so another process can claim or symlink it first. `mkstemp()` / `NamedTemporaryFile` create atomically |
| `named-tempfile-reopen` | warning | `open(handle.name)` for a `NamedTemporaryFile`: on Windows the still-open file cannot be reopened by name, and `delete=True` removes it on close. Write through the handle, or `delete=False` and clean up |
| `windows-invalid-name` | error / warning | `Path("CON.txt")` and friends (CON/PRN/AUX/NUL/COM1-9/LPT1-9 are reserved on Windows), trailing dots/spaces Windows silently strips, and `< > : " \| ? *` in filenames. Glob `*` is left alone |
| `path-prefix-check` | warning | `str(p).startswith(str(base))`: `/srv/app_evil` starts with `/srv/app`, and `..`/symlinks walk out without changing the string. `resolve()` both, check `is_relative_to` |
| `path-split-separator` | warning | `file_path.split("/")[-1]`, `os.path.basename("a/b/")` (which is `""`): one-separator assumptions and empty trailing pieces. Use `.parts`, `.name`, `.parent` |
| `separator-assumption` | warning | `"/" in file_path`, `endswith("/")` as a directory test, `startswith("/")` as an absolute test (misses `C:\...` and UNC): answers differ by platform. Use `is_dir()` / `is_absolute()` |
| `bytes-str-path-mix` | error | `os.path.join("a", b"b")` and `Path(base) / b"data.csv"`: TypeError at runtime. Decode with `os.fsdecode` |
| `open-no-encoding` | info | `open(p)` / `read_text()` in text mode with no `encoding=`: the locale encoding decides (UTF-8 vs cp1252), so the same file decodes differently by machine. Binary mode is left alone |

## What it is not

It is not a security audit. It will not tell you whether your
base directory is the right one, whether a resolved path stays
put after a symlink is swapped a microsecond later, or whether
the file you are about to delete deserved it. It finds the
places where path handling as string handling quietly disagrees
with how paths actually work, and explains the disagreement.

## Limitations

Honest ones, so you know where the edges are:

- It has no types and no dataflow. Rules key off names
  (`user_filename`, `base_dir`, `config_path`, ...) and literal
  shapes, so a traversal target in a variable called `x` slips
  past the name-based rules, and a hard-coded, already-validated
  `user_filename` still draws a finding. A finding is a prompt
  to show the validation, not a verdict that it is missing.
- Variable tracking is deliberately crude: a name assigned
  `NamedTemporaryFile(...)`, `os.listdir(...)` or `Path(...)`
  anywhere in the file counts as holding that kind of value,
  with no scopes or branch analysis. Reusing one name for two
  things can produce a finding you have to dismiss by eye.
- Literal rules only fire in path-shaped contexts -- assigned
  to a path-named variable, passed to `open`/`Path`/`join` and
  friends -- so a `/Users/...` string in a log message or a
  docstring is ignored, and so is one stored in a variable
  called `x`.
- It reads one file at a time and does not follow imports, so
  a base directory anchored correctly in a helper module still
  looks unanchored here, and validation three modules away is
  invisible.
- Some findings are judgment calls. `open("data.csv")` is
  exactly right for a CLI that should read from the working
  directory, and `mkdir()` without `exist_ok` is right when an
  existing directory means something is wrong. The rule says
  what the assumption costs; keeping it is your call.
- Only `*.py` files are picked up when scanning a directory.
  Notebooks and templates have to be extracted first -- or
  piped in through stdin.

## Contributing

Issues and pull requests are welcome. A new rule needs a
positive and a negative test, a stable rule id, and a message
that explains the actual path behavior -- what the joined,
split, or compared value really is -- plus the fix. Rules that
would fire on ordinary string code that merely mentions a path
will be asked to narrow themselves by name or shape first;
keeping false positives low is the whole point.

## Development

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
