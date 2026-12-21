"""Scan Python for path-handling mistakes that break elsewhere.

The script worked on the laptop it was written on. It read
``/Users/alice/project/data.csv``, joined paths with
``base + "/" + name``, checked ``name.endswith(".txt")``, and
opened ``"config.yaml"`` assuming the working directory was the
project root. Then it ran in CI, on Windows, from cron, or as a
service with a different working directory, and every one of
those quiet assumptions turned into a file-not-found, a path
that silently discarded its first half
(``os.path.join("/srv/app", "/etc/passwd")`` is ``/etc/passwd``),
or a check that accepted the wrong file. None of it raises at
the point of the mistake; paths are strings with structure and
operating-system rules attached, and treating them as plain
strings is where these bugs live.

path-traps parses Python source with the standard library
``ast`` module and flags the shapes that produce those bugs:
absolute segments discarding a join base, hard-coded home and
``/tmp`` paths, backslash separators, ``~`` that nobody expands,
relative paths that depend on the working directory, suffix
checks that miss ``.TXT`` or can never match ``.tar.gz``,
``glob("**/...")`` without ``recursive=True``, exists-then-open
races, ``tempfile.mktemp``, prefix checks that accept a sibling
directory, and friends. Each finding explains what actually
happens to the path and suggests the fix -- usually ``pathlib``,
anchoring to ``Path(__file__).resolve().parent``, and comparing
resolved paths instead of string prefixes.

It is a focused trap-finder, not a type checker or a security
audit. It never imports or executes the code it scans, and it
only knows what names and literal shapes tell it: a variable
called ``upload_path`` gets traversal rules, a variable called
``x`` mostly does not. Standard library only, Python 3.9+.
"""

import argparse
import ast
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Set

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Name classification. Most rules key off names, because the same
# string operation that is a bug for a filename is fine for a
# log line.
# ------------------------------------------------------------------

PATH_TOKENS = {"path", "paths", "file", "files", "filename",
               "filepath", "pathname", "dir", "directory", "folder",
               "root", "base", "home", "tmp", "temp", "config",
               "data", "log", "output", "input", "src", "dst",
               "dest", "destination", "source", "location",
               "prefix", "suffix", "stem", "name"}
USER_TOKENS = {"user", "upload", "uploaded", "request", "input",
               "untrusted", "supplied", "provided", "external",
               "given", "client", "form", "query"}
URL_TOKENS = {"url", "uri", "href", "link", "endpoint"}
PATH_FUNCS = {"Path", "PurePath", "PosixPath", "WindowsPath",
              "PurePosixPath", "PureWindowsPath", "open",
              "join", "basename", "dirname", "splitext",
              "expanduser", "expandvars", "abspath", "realpath",
              "normpath", "exists", "isfile", "isdir", "mkdir",
              "makedirs", "remove", "unlink", "rmtree", "rmdir",
              "listdir", "scandir", "glob", "iglob", "read_csv",
              "read_excel", "read_table", "loadtxt", "genfromtxt"}
PATH_METHODS = {"open", "read_text", "write_text", "read_bytes",
                "write_bytes", "mkdir", "glob", "rglob", "unlink",
                "rename", "replace", "touch", "exists", "is_file",
                "is_dir", "with_suffix", "with_name", "with_stem",
                "joinpath", "iterdir"}
RESERVED_WINDOWS = {"CON", "PRN", "AUX", "NUL"} | {
    "%s%d" % (kind, n) for kind in ("COM", "LPT")
    for n in range(1, 10)}

HOME_RE = re.compile(
    r"^(?:/Users/[^/]+/|/home/[^/]+/|/root/|[A-Za-z]:[\\/]Users[\\/])")
TMP_RE = re.compile(r"^(?:/tmp/|/var/tmp/|[A-Za-z]:[\\/]Temp[\\/])",
                    re.IGNORECASE)
DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
BACKSLASH_PATH_RE = re.compile(r"[\w.\-]+(?:\\[\w.\- ]+)+")
EXT_RE = re.compile(r"^\.[A-Za-z0-9]{1,8}$")


def _tokens(name):
    if not name:
        return set()
    parts = re.split(r"[^A-Za-z0-9]+", name)
    out = set()
    for part in parts:
        for piece in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+"
                                r"|[A-Z]+|[0-9]+", part):
            out.add(piece.lower())
    return out


def _name_of(node):
    """Best-effort plain name for a Name/Attribute/Subscript."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name_of(node.value)
        return (base + "." + node.attr) if base else node.attr
    if isinstance(node, ast.Subscript):
        return _name_of(node.value)
    if isinstance(node, ast.Call):
        return _name_of(node.func)
    return None


def _last(name):
    return name.rsplit(".", 1)[-1] if name else None


def _is_pathish(node):
    name = _name_of(node)
    if not name:
        return False
    if isinstance(node, ast.Attribute) and node.attr in (
            "name", "stem", "suffix", "parent", "parts"):
        return True
    return bool(_tokens(name) & PATH_TOKENS)


def _is_userish(node):
    name = _name_of(node)
    return bool(name and _tokens(name) & USER_TOKENS)


def _is_urlish(node):
    name = _name_of(node)
    return bool(name and _tokens(name) & URL_TOKENS)


def _str_literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _bytes_literal(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        return node.value
    return None


def _is_absolute_literal(text):
    return bool(text) and (text.startswith("/")
                           or text.startswith("\\\\")
                           or DRIVE_RE.match(text))


def _looks_like_path_literal(text):
    if not text or "://" in text:
        return False
    if "/" in text or "\\" in text:
        return True
    return bool(re.match(r"^[\w.\- ]+\.[A-Za-z0-9]{1,8}$", text))


class _Scanner(ast.NodeVisitor):
    def __init__(self, text, filename):
        self.text = text
        self.filename = filename
        self.findings = []
        self.parents = {}
        # File-wide, deliberately crude variable tracking: a name
        # assigned one of these anywhere counts as holding it.
        self.named_temp_vars = set()   # NamedTemporaryFile(...)
        self.listing_vars = set()      # os.listdir / iterdir / glob
        self.path_vars = set()         # Path(...) / join(...)

    # -- plumbing -------------------------------------------------

    def add(self, node, severity, code, message):
        self.findings.append(Finding(
            self.filename, getattr(node, "lineno", 1),
            severity, code, message))

    def run(self):
        try:
            tree = ast.parse(self.text)
        except SyntaxError as exc:
            self.findings.append(Finding(
                self.filename, exc.lineno or 1, "error",
                "syntax-error",
                "file does not parse (%s), so nothing in it was "
                "scanned" % (exc.msg or "syntax error")))
            return self.findings
        for node in ast.walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
        self._collect_assignments(tree)
        self.visit(tree)
        seen = set()
        unique = []
        for finding in self.findings:
            key = (finding.line, finding.code, finding.message)
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        unique.sort(key=lambda f: (f.line,
                                   SEVERITY_RANK[f.severity],
                                   f.code))
        return unique

    def _collect_assignments(self, tree):
        for node in ast.walk(tree):
            targets, value = [], None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value:
                targets, value = [node.target], node.value
            elif isinstance(node, ast.With):
                for item in node.items:
                    if item.optional_vars is not None:
                        self._record(item.optional_vars,
                                     item.context_expr)
                continue
            else:
                continue
            for target in targets:
                self._record(target, value)

    def _record(self, target, value):
        if not isinstance(target, ast.Name) or value is None:
            return
        if not isinstance(value, ast.Call):
            return
        func = _last(_name_of(value.func))
        if func in ("NamedTemporaryFile", "TemporaryFile"):
            self.named_temp_vars.add(target.id)
        elif func in ("listdir", "scandir", "iterdir", "glob",
                      "rglob", "iglob"):
            self.listing_vars.add(target.id)
        elif func in ("Path", "PurePath", "PosixPath",
                      "WindowsPath", "join"):
            self.path_vars.add(target.id)

    def _ancestors(self, node):
        parent = self.parents.get(node)
        while parent is not None:
            yield parent
            parent = self.parents.get(parent)

    def _in_call_named(self, node, names):
        for parent in self._ancestors(node):
            if isinstance(parent, ast.Call):
                if _last(_name_of(parent.func)) in names:
                    return True
            if isinstance(parent, (ast.FunctionDef, ast.ClassDef)):
                break
        return False

    def _path_literal_context(self, node):
        """Is this string literal being used as a path?"""
        for parent in self._ancestors(node):
            if isinstance(parent, ast.Call):
                func = _last(_name_of(parent.func))
                if func in PATH_FUNCS or func in PATH_METHODS:
                    return True
                # print("/Users/...") and friends: not a path use.
                return func in ("str", "repr")
            if isinstance(parent, ast.Assign):
                return any(_is_pathish(t) for t in parent.targets)
            if isinstance(parent, ast.AnnAssign):
                return _is_pathish(parent.target)
            if isinstance(parent, ast.BinOp) and isinstance(
                    parent.op, (ast.Div, ast.Add)):
                other = parent.right if parent.left is node \
                    else parent.left
                text = _str_literal(node)
                return _is_pathish(other) or bool(
                    text and _looks_like_path_literal(text))
            if isinstance(parent, (ast.FunctionDef, ast.ClassDef,
                                   ast.Module)):
                return False
        return False

    # -- string literals used as paths ----------------------------

    def visit_Constant(self, node):
        text = _str_literal(node)
        if text is None or not self._path_literal_context(node):
            return
        if HOME_RE.match(text):
            self.add(node, "warning", "hardcoded-home-path",
                     "%r is one person's home directory: it exists "
                     "only on that machine and that account, so "
                     "the same code fails for every other user, "
                     "in CI, and in a container -- anchor to "
                     "Path(__file__).resolve().parent, "
                     "Path.home(), or a config/environment value "
                     "instead" % text)
        elif TMP_RE.match(text):
            self.add(node, "warning", "hardcoded-tmp-path",
                     "%r hard-codes the temp directory: the name "
                     "is predictable (another user or process can "
                     "pre-create or symlink it), it may not be "
                     "writable or even exist elsewhere, and "
                     "nothing cleans it up -- use tempfile "
                     "(NamedTemporaryFile / TemporaryDirectory), "
                     "which picks a safe unique name under the "
                     "system temp dir" % text)
        if (text.startswith("~/") or text.startswith("~\\")
                or re.match(r"^~[\w.\-]+/", text)
                or text.startswith(("$HOME/", "${HOME}/",
                                    "%USERPROFILE%\\",
                                    "%USERPROFILE%/"))):
            if not self._in_call_named(
                    node, {"expanduser", "expandvars"}):
                self.add(node, "error", "unexpanded-tilde-or-env",
                         "%r is never expanded by open() or "
                         "Path(): the shell does ~ and $HOME "
                         "expansion, Python does not, so this "
                         "looks for a directory literally named "
                         "'~' (or '$HOME') under the working "
                         "directory -- use Path.home() / ... or "
                         "os.path.expanduser(...)" % text)
        if "\\" in text and BACKSLASH_PATH_RE.search(text) \
                and not DRIVE_RE.match(text):
            self.add(node, "warning", "windows-backslash-separator",
                     "%r uses backslash separators: on POSIX a "
                     "backslash is an ordinary filename "
                     "character, so this is one file with "
                     "backslashes in its name, not a nested "
                     "path, and in a non-raw string sequences "
                     "like \\t and \\n are escapes, not "
                     "separators at all -- write it with '/' "
                     "(Windows APIs accept it) or build it with "
                     "Path(...) / ..." % text)
        self._check_windows_name(node, text)

    def _check_windows_name(self, node, text):
        if "://" in text or "*" in text and self._in_call_named(
                node, {"glob", "rglob", "iglob"}):
            return
        segment = re.split(r"[/\\]", text.rstrip("/\\"))[-1] \
            if text.strip("/\\") else ""
        if not segment or segment in (".", ".."):
            return
        stem = segment.split(".", 1)[0].upper()
        if stem in RESERVED_WINDOWS:
            self.add(node, "error", "windows-invalid-name",
                     "%r: %s is a reserved Windows device name "
                     "(CON, PRN, AUX, NUL, COM1-9, LPT1-9, with "
                     "or without an extension), so creating "
                     "this file fails on Windows no matter what "
                     "directory it is in -- pick a different "
                     "name" % (text, stem))
        elif segment != segment.rstrip(" ."):
            self.add(node, "warning", "windows-invalid-name",
                     "%r ends in a space or a dot: Windows "
                     "silently strips trailing spaces and dots "
                     "from filenames, so the file created is "
                     "not the name written here and later "
                     "lookups by this exact string miss -- drop "
                     "the trailing character" % text)
        elif re.search(r'[<>:"|?*]', segment) \
                and not DRIVE_RE.match(text):
            self.add(node, "warning", "windows-invalid-name",
                     "%r contains a character Windows forbids "
                     "in filenames (< > : \" | ? *): it can be "
                     "created on POSIX and then breaks checkout, "
                     "copying, and opening on Windows -- keep "
                     "filenames to letters, digits, '-', '_' "
                     "and '.'" % text)

    # -- joins: os.path.join and Path / ... -----------------------

    def _check_join(self, node):
        args = node.args
        if len(args) < 2:
            return
        # Bytes/str mix: join("a", b"b") is a TypeError.
        kinds = set()
        for arg in args:
            if _str_literal(arg) is not None:
                kinds.add("str")
            elif _bytes_literal(arg) is not None:
                kinds.add("bytes")
        if kinds == {"str", "bytes"}:
            self.add(node, "error", "bytes-str-path-mix",
                     "os.path.join() mixing str and bytes "
                     "arguments raises TypeError at runtime: "
                     "decode the bytes (os.fsdecode) or encode "
                     "the str (os.fsencode) so every segment "
                     "is the same type")
        for arg in args[1:]:
            text = _str_literal(arg)
            if text is not None and _is_absolute_literal(text):
                self.add(node, "error", "join-absolute-discards",
                         "os.path.join(..., %r): an absolute "
                         "segment discards everything before it, "
                         "so the base directory is silently "
                         "thrown away and the result is just "
                         "%r -- drop the leading separator if "
                         "the segment was meant to be relative, "
                         "or join deliberately and check the "
                         "result stays under the base" % (text, text))
            elif text is not None and DRIVE_RE.match(text):
                self.add(node, "error", "join-absolute-discards",
                         "os.path.join(..., %r): a segment with "
                         "a drive letter discards the base on "
                         "Windows -- make the segment relative "
                         "or check the joined result" % text)
            self._check_traversal_arg(node, arg)

    def _check_traversal_arg(self, node, arg):
        text = _str_literal(arg)
        if text is not None:
            if ".." in re.split(r"[/\\]", text):
                self.add(node, "warning", "path-traversal-join",
                         "joining %r walks up out of the base "
                         "directory: '..' segments are not "
                         "collapsed or checked by join/Path, so "
                         "the result can point anywhere the "
                         "process can read -- resolve() the "
                         "result and verify it is inside the "
                         "intended base (Path.is_relative_to)" % text)
            return
        if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
            for sub in ast.walk(arg):
                piece = _str_literal(sub)
                if piece and ".." in re.split(r"[/\\]", piece):
                    self.add(node, "warning", "path-traversal-join",
                             "'..' concatenated into a joined "
                             "path walks up out of the base "
                             "directory, and join/Path neither "
                             "collapse nor check it -- resolve() "
                             "the result and verify it stays "
                             "inside the intended base "
                             "(Path.is_relative_to)")
                    return
        if _is_userish(arg):
            name = _name_of(arg)
            self.add(node, "warning", "path-traversal-join",
                     "joining caller-supplied %s straight onto "
                     "a base directory: a value like "
                     "'../../etc/passwd' or an absolute path "
                     "escapes the base (an absolute value "
                     "discards it entirely) -- reject '/' and "
                     "'..' in the value, or resolve() the "
                     "result and check Path.is_relative_to(base)"
                     % name)

    def visit_BinOp(self, node):
        if isinstance(node.op, ast.Div):
            self._check_path_div(node)
        elif isinstance(node.op, ast.Add):
            self._check_path_concat(node)
        self.generic_visit(node)

    def _check_path_div(self, node):
        left, right = node.left, node.right
        left_is_path = (
            (isinstance(left, ast.Call)
             and _last(_name_of(left.func)) in PATH_FUNCS)
            or _is_pathish(left)
            or (isinstance(left, ast.Name)
                and left.id in self.path_vars)
            or isinstance(left, ast.BinOp))
        if not left_is_path:
            return
        if _bytes_literal(right) is not None:
            self.add(node, "error", "bytes-str-path-mix",
                     "Path / bytes raises TypeError: pathlib "
                     "paths are str paths -- decode with "
                     "os.fsdecode(...) first")
            return
        text = _str_literal(right)
        if text is not None and _is_absolute_literal(text):
            self.add(node, "error", "path-div-absolute",
                     "Path(...) / %r: an absolute right-hand "
                     "side discards the left-hand side entirely, "
                     "so the result is just %r and the base you "
                     "built is silently unused -- drop the "
                     "leading separator if it was meant to be "
                     "relative" % (text, text))
            return
        self._check_traversal_arg(node, right)

    def _flatten_add(self, node):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._flatten_add(node.left) + \
                self._flatten_add(node.right)
        return [node]

    def _check_path_concat(self, node):
        # Only judge the outermost + in a chain.
        parent = self.parents.get(node)
        if isinstance(parent, ast.BinOp) and isinstance(
                parent.op, ast.Add):
            return
        parts = self._flatten_add(node)
        literals = [_str_literal(p) for p in parts]
        variables = [p for p in parts
                     if _str_literal(p) is None]
        if not variables:
            return
        joined_literals = "".join(t for t in literals if t)
        if "://" in joined_literals:
            return  # a URL, not a filesystem path
        separator = [t for t in literals
                     if t and (t in ("/", "\\")
                               or t.endswith(("/", "\\"))
                               or t.startswith(("/", "\\")))]
        pathish = any(_is_pathish(v) for v in variables) or \
            _looks_like_path_literal(joined_literals)
        dotdot = any(t and ".." in re.split(r"[/\\]", t)
                     for t in literals if t)
        if dotdot and separator:
            self.add(node, "warning", "path-traversal-join",
                     "'..' built into a path by string "
                     "concatenation walks up out of the base "
                     "directory, and nothing collapses or "
                     "checks it -- build with Path, resolve() "
                     "the result, and verify it stays inside "
                     "the intended base (Path.is_relative_to)")
            return
        if separator and pathish:
            self.add(node, "warning", "path-string-concat",
                     "path built by string concatenation with "
                     "a literal separator: it produces '//' or "
                     "a missing separator depending on whether "
                     "the pieces happen to end/start with '/', "
                     "uses the wrong separator on Windows, and "
                     "an absolute piece does not discard the "
                     "base the way join would, so the result "
                     "differs by platform and input -- use "
                     "Path(base) / name or os.path.join(base, "
                     "name)")

    def visit_JoinedStr(self, node):
        literals = [v.value for v in node.values
                    if isinstance(v, ast.Constant)
                    and isinstance(v.value, str)]
        formatted = [v for v in node.values
                     if isinstance(v, ast.FormattedValue)]
        text = "".join(literals)
        if formatted and "://" not in text and "/" in text and (
                _looks_like_path_literal(text)
                or any(_is_pathish(v.value) for v in formatted)):
            self.add(node, "warning", "path-string-concat",
                     "path built with an f-string and a literal "
                     "'/': separator duplication/omission and "
                     "the wrong separator on Windows are baked "
                     "in, and a value containing '/' or '..' "
                     "changes the directory structure -- use "
                     "Path(base) / name or os.path.join(base, "
                     "name)")
        self.generic_visit(node)

    # -- comparisons ----------------------------------------------

    def visit_Compare(self, node):
        operands = [node.left] + list(node.comparators)
        for op, left, right in zip(node.ops, operands, operands[1:]):
            self._check_comparison(node, op, left, right)
        self.generic_visit(node)

    def _is_suffix_expr(self, node):
        return isinstance(node, ast.Attribute) \
            and node.attr == "suffix"

    def _check_comparison(self, node, op, left, right):
        # "/" in path / "\\" in path: separator assumption.
        if isinstance(op, (ast.In, ast.NotIn)):
            text = _str_literal(left)
            if text in ("/", "\\") and _is_pathish(right) \
                    and not _is_urlish(right):
                self.add(node, "warning", "separator-assumption",
                         "%r in %s assumes one separator: "
                         "Windows paths use '\\\\' (and accept "
                         "'/'), POSIX paths never contain '\\\\' "
                         "as a separator, so this test answers "
                         "differently by platform -- use "
                         "Path(...).parts, .parent or .name "
                         "instead of searching the string"
                         % (text, _name_of(right)))
            return
        if not isinstance(op, (ast.Eq, ast.NotEq)):
            return
        for expr, other in ((left, right), (right, left)):
            text = _str_literal(other)
            if text is None:
                continue
            if self._is_suffix_expr(expr):
                if text.count(".") >= 2:
                    self.add(node, "error", "suffix-multi-dot",
                             ".suffix == %r can never be True: "
                             "Path.suffix is only the final "
                             "extension ('.gz' for "
                             "'archive.tar.gz'), the rest is in "
                             ".stem -- compare ''.join(.suffixes) "
                             "or check the full name with "
                             ".name.endswith(%r)" % (text, text))
                elif EXT_RE.match(text) and text == text.lower() \
                        and text != text.upper():
                    self.add(node, "warning", "suffix-endswith-case",
                             ".suffix == %r misses %r: suffix "
                             "keeps the case from the filename, "
                             "and files arrive as .TXT/.JPG from "
                             "Windows and cameras all the time "
                             "-- compare .suffix.lower() == %r"
                             % (text, text.upper(), text))
                return
            # filename == "README.md": case-sensitive name check.
            name = _name_of(expr)
            if name and _is_pathish(expr) and not _is_urlish(expr) \
                    and _looks_like_path_literal(text) \
                    and text != text.lower() \
                    and text != text.upper():
                self.add(node, "warning", "suffix-endswith-case",
                         "%s == %r is a case-sensitive name "
                         "check: on case-insensitive filesystems "
                         "(default Windows and macOS) 'readme.md' "
                         "and 'README.md' are the same file, so "
                         "the same directory passes here and "
                         "fails there depending on how the name "
                         "was typed -- compare .lower() on both "
                         "sides if the name is meant to match "
                         "loosely" % (name, text))
                return

    # -- calls ------------------------------------------------------

    def visit_Call(self, node):
        func_name = _name_of(node.func)
        short = _last(func_name)
        receiver = node.func.value if isinstance(
            node.func, ast.Attribute) else None
        keywords = {kw.arg: kw.value for kw in node.keywords
                    if kw.arg}

        if short == "join" and not (
                isinstance(node.func, ast.Attribute)
                and _str_literal(receiver) is not None):
            # os.path.join / path.join / bare join from os.path.
            # "sep".join(...) has a literal receiver, handled above.
            if func_name == "join" or (func_name and "path" in
                                       _tokens(func_name)):
                self._check_join(node)
        elif short == "joinpath":
            for arg in node.args:
                text = _str_literal(arg)
                if text is not None and _is_absolute_literal(text):
                    self.add(node, "error", "path-div-absolute",
                             "joinpath(%r): an absolute argument "
                             "discards the path it is joined "
                             "onto, exactly like Path(...) / %r "
                             "-- drop the leading separator if "
                             "it was meant to be relative"
                             % (text, text))
                else:
                    self._check_traversal_arg(node, arg)
        elif short == "mktemp":
            self.add(node, "error", "mktemp-race",
                     "tempfile.mktemp() only invents a name; it "
                     "does not create the file, so another "
                     "process can create or symlink that path "
                     "before you open it (the classic temp-file "
                     "race) -- use NamedTemporaryFile or "
                     "mkstemp(), which create the file atomically")
        elif short in ("glob", "iglob", "rglob"):
            self._check_glob(node, short, receiver, keywords)
        elif short == "mkdir":
            self._check_mkdir(node, receiver, keywords)
        elif short == "makedirs":
            if "exist_ok" not in keywords:
                self.add(node, "warning", "mkdir-no-exist-ok",
                         "os.makedirs() without exist_ok=True "
                         "raises FileExistsError when the "
                         "directory is already there -- on a "
                         "re-run, in parallel workers, or when "
                         "another process created it first -- "
                         "pass exist_ok=True if existing is fine")
        elif short == "rmtree":
            self._check_rmtree(node)
        elif short in ("remove", "unlink", "rmdir"):
            self._check_remove(node, short, receiver)
        elif short == "open":
            self._check_open(node, receiver, keywords)
        elif short in ("read_text", "write_text"):
            self._check_text_io(node, short, receiver, keywords)
        elif short in ("read_csv", "read_excel", "read_table",
                       "loadtxt", "genfromtxt"):
            if node.args:
                self._check_relative_literal(node, node.args[0])
        elif short == "with_suffix":
            self._check_with_suffix(node)
        elif short == "endswith":
            self._check_endswith(node, receiver)
        elif short == "startswith":
            self._check_startswith(node, receiver)
        elif short in ("split", "rsplit"):
            self._check_split(node, receiver)
        elif short == "basename":
            if node.args:
                text = _str_literal(node.args[0])
                if text and len(text) > 1 and text.endswith("/"):
                    self.add(node, "warning", "path-split-separator",
                             "os.path.basename(%r) is '' -- a "
                             "trailing slash makes the last "
                             "component empty, unlike "
                             "Path(%r).name which is %r -- strip "
                             "the trailing separator or use "
                             "pathlib" % (text, text,
                                          text.rstrip("/")
                                          .rsplit("/", 1)[-1]))
        elif short in ("dirname", "Path", "PurePath", "PosixPath",
                       "WindowsPath"):
            self._check_argv0(node)
        elif short == "listdir" or short == "scandir" \
                or short == "iterdir":
            pass  # judged at the subscript, if any

        # NamedTemporaryFile reopened by name (any open/Path call).
        if short in ("open", "Path", "PurePath"):
            self._check_named_temp_reopen(node)
        self.generic_visit(node)

    def _check_glob(self, node, short, receiver, keywords):
        pattern = _str_literal(node.args[0]) if node.args else None
        is_path_glob = receiver is not None and (
            _is_pathish(receiver)
            or (isinstance(receiver, ast.Name)
                and receiver.id in self.path_vars)
            or (isinstance(receiver, ast.Call)
                and _last(_name_of(receiver.func)) in PATH_FUNCS))
        if pattern is not None and is_path_glob \
                and _is_absolute_literal(pattern):
            self.add(node, "error", "path-glob-absolute",
                     "Path.%s(%r) raises NotImplementedError: "
                     "pathlib glob patterns must be relative to "
                     "the path they are called on -- anchor the "
                     "absolute part in the Path itself, e.g. "
                     "Path(%r).%s(%r)"
                     % (short, pattern,
                        pattern.rsplit("/", 1)[0] or "/",
                        short, pattern.rsplit("/", 1)[-1]))
            return
        if pattern is not None and not is_path_glob \
                and "**" in pattern:
            recursive = keywords.get("recursive")
            enabled = isinstance(recursive, ast.Constant) \
                and recursive.value is True
            if not enabled:
                self.add(node, "warning", "glob-double-star-not-recursive",
                         "glob(%r) without recursive=True: '**' "
                         "behaves like a plain '*', matching one "
                         "directory level, so nested files are "
                         "silently missed -- pass recursive=True "
                         "(or use Path.rglob, where '**' is "
                         "always recursive)" % pattern)

    def _check_mkdir(self, node, receiver, keywords):
        is_path_mkdir = receiver is not None and (
            _is_pathish(receiver)
            or (isinstance(receiver, ast.Name)
                and receiver.id in self.path_vars)
            or (isinstance(receiver, ast.Call)
                and _last(_name_of(receiver.func)) in PATH_FUNCS))
        if not is_path_mkdir:
            return
        exist_ok = keywords.get("exist_ok")
        enabled = isinstance(exist_ok, ast.Constant) \
            and exist_ok.value is True
        if not enabled:
            parents = keywords.get("parents")
            has_parents = isinstance(parents, ast.Constant) \
                and parents.value is True
            extra = "" if has_parents else (
                ", and without parents=True it also fails "
                "when a parent directory is missing")
            self.add(node, "warning", "mkdir-no-exist-ok",
                     "Path.mkdir() without exist_ok=True raises "
                     "FileExistsError when the directory already "
                     "exists -- on a re-run or when two workers "
                     "race to create it%s -- pass "
                     "mkdir(parents=True, exist_ok=True) if "
                     "existing is fine" % extra)

    def _check_rmtree(self, node):
        if not node.args:
            return
        arg = node.args[0]
        text = _str_literal(arg)
        if text is not None:
            if text in ("/", "~", ".", "..") or HOME_RE.match(text):
                self.add(node, "error", "destructive-path-variable",
                         "shutil.rmtree(%r) recursively deletes "
                         "that whole tree with no undo -- if this "
                         "is really intended, it deserves a "
                         "comment and a guard, because a small "
                         "edit to this literal is catastrophic"
                         % text)
            return
        if _is_userish(arg):
            self.add(node, "error", "destructive-path-variable",
                     "shutil.rmtree(%s): recursively deleting a "
                     "caller-supplied path means a value like "
                     "'/' or '../..' wipes far more than "
                     "intended, with no undo -- resolve() it "
                     "and verify it is inside the one directory "
                     "you mean to clean" % _name_of(arg))
        else:
            self.add(node, "warning", "destructive-path-variable",
                     "shutil.rmtree(%s) recursively deletes "
                     "whatever this variable holds at runtime; "
                     "if it can ever be '/', a home directory, "
                     "or an empty/default value, the damage is "
                     "total and unrecoverable -- resolve() it "
                     "and check it is inside the intended "
                     "parent before deleting" % _name_of(arg))

    def _check_remove(self, node, short, receiver):
        target = receiver if short == "unlink" and receiver \
            is not None else (node.args[0] if node.args else None)
        if target is not None and _is_userish(target):
            self.add(node, "warning", "destructive-path-variable",
                     "%s on caller-supplied %s: a value like "
                     "'../../important' deletes outside the "
                     "intended directory -- resolve() it and "
                     "verify it is inside the expected base "
                     "first" % (short, _name_of(target)))

    def _check_relative_literal(self, node, arg):
        text = _str_literal(arg)
        if text is None or not text or text == "-":
            return
        if _is_absolute_literal(text) or text.startswith(
                ("~", "$", "%")):
            return
        if "/" in text or "\\" in text or \
                re.match(r"^[\w.\- ]+\.[A-Za-z0-9]{1,8}$", text):
            self.add(node, "warning", "relative-path-cwd",
                     "%r is relative to the process working "
                     "directory, not to this script: it works "
                     "when launched from the project root and "
                     "breaks under cron, a service manager, an "
                     "IDE with a different working directory, "
                     "or a test runner -- anchor it with "
                     "Path(__file__).resolve().parent / %r if "
                     "it lives next to the code" % (text, text))

    def _check_open(self, node, receiver, keywords):
        if node.args:
            arg = node.args[0]
            if isinstance(arg, ast.Call) and _last(
                    _name_of(arg.func)) in PATH_FUNCS and arg.args:
                self._check_relative_literal(node, arg.args[0])
            else:
                self._check_relative_literal(node, arg)
        mode = None
        if len(node.args) > 1:
            mode = _str_literal(node.args[1])
        if "mode" in keywords:
            mode = _str_literal(keywords["mode"]) or mode
        if mode is not None and "b" in mode:
            return
        if mode is None and len(node.args) > 1:
            return  # mode is a variable; cannot tell text/binary
        if "encoding" not in keywords:
            self.add(node, "info", "open-no-encoding",
                     "open() in text mode without encoding=: "
                     "the locale encoding is used (UTF-8 on "
                     "most Linux, cp1252 on many Windows "
                     "installs), so the same file decodes "
                     "differently -- or raises "
                     "UnicodeDecodeError -- by machine -- pass "
                     "encoding='utf-8' explicitly")

    def _check_text_io(self, node, short, receiver, keywords):
        if isinstance(receiver, ast.Call) and _last(
                _name_of(receiver.func)) in PATH_FUNCS \
                and receiver.args:
            self._check_relative_literal(node, receiver.args[0])
        if "encoding" not in keywords:
            self.add(node, "info", "open-no-encoding",
                     "Path.%s() without encoding=: the locale "
                     "encoding is used (UTF-8 on most Linux, "
                     "cp1252 on many Windows installs), so the "
                     "same file decodes differently by machine "
                     "-- pass encoding='utf-8' explicitly" % short)

    def _check_with_suffix(self, node):
        if not node.args:
            return
        text = _str_literal(node.args[0])
        if text is None:
            return
        if text.count(".") >= 2:
            self.add(node, "error", "suffix-multi-dot",
                     "with_suffix(%r) raises ValueError: a "
                     "suffix is a single final extension, so "
                     "'.tar.gz' is invalid -- use "
                     "with_name(stem + %r) or replace the "
                     "suffixes one at a time" % (text, text))
        elif text and not text.startswith("."):
            self.add(node, "error", "with-suffix-no-dot",
                     "with_suffix(%r) raises ValueError: the "
                     "suffix must start with a dot (or be '' "
                     "to remove it) -- write with_suffix(%r)"
                     % (text, "." + text))
        elif text == ".":
            self.add(node, "error", "with-suffix-no-dot",
                     "with_suffix('.') raises ValueError: '.' "
                     "alone is not a valid suffix -- use '' to "
                     "remove the suffix")

    def _check_endswith(self, node, receiver):
        if receiver is None or not node.args:
            return
        text = _str_literal(node.args[0])
        if text is None:
            return
        if text == "/" and _is_pathish(receiver) \
                and not _is_urlish(receiver):
            self.add(node, "warning", "separator-assumption",
                     "%s.endswith('/') to detect a directory: "
                     "Windows paths end in '\\\\', and a "
                     "directory path often has no trailing "
                     "separator at all -- ask the filesystem "
                     "with Path(...).is_dir() instead"
                     % _name_of(receiver))
            return
        if EXT_RE.match(text) and text == text.lower() \
                and _is_pathish(receiver) \
                and not _is_urlish(receiver):
            # name.lower().endswith(...) is the fixed form.
            if isinstance(receiver, ast.Call) and _last(
                    _name_of(receiver.func)) in ("lower", "casefold"):
                return
            self.add(node, "warning", "suffix-endswith-case",
                     "endswith(%r) misses %r and also matches "
                     "names that merely end that way: files "
                     "arrive with uppercase extensions from "
                     "Windows and cameras, and 'notes.txt.bak' "
                     "style names slip past looser checks -- "
                     "compare Path(name).suffix.lower() == %r"
                     % (text, text.upper(), text))

    def _check_startswith(self, node, receiver):
        if receiver is None or not node.args:
            return
        arg = node.args[0]
        text = _str_literal(arg)
        if text == "/" and _is_pathish(receiver) \
                and not _is_urlish(receiver):
            self.add(node, "warning", "separator-assumption",
                     "%s.startswith('/') as an absolute-path "
                     "check misses Windows absolutes ('C:\\\\...' "
                     "and '\\\\\\\\server\\\\share') and treats "
                     "a lone '/' differently by drive -- use "
                     "Path(...).is_absolute() / "
                     "os.path.isabs(...)" % _name_of(receiver))
            return
        if text is not None and "://" in text:
            return
        # Prefix check on a path: str(p).startswith(str(base)),
        # os.path.abspath(p).startswith(base), path.startswith(dir)
        receiver_pathish = _is_pathish(receiver) or (
            isinstance(receiver, ast.Call) and _last(
                _name_of(receiver.func)) in (
                "str", "abspath", "absolute", "normpath",
                "realpath", "resolve", "expanduser")
            and any(_is_pathish(a) for a in receiver.args)) or (
            isinstance(receiver, ast.Name)
            and receiver.id in self.path_vars)
        arg_pathish = _is_pathish(arg) or (
            isinstance(arg, ast.Call) and _last(
                _name_of(arg.func)) in ("str", "abspath", "absolute",
                                        "normpath", "realpath",
                                        "resolve")
            and any(_is_pathish(a) for a in arg.args)) or (
            text is not None and _looks_like_path_literal(text)
            and "/" in text)
        both_str_calls = (
            isinstance(receiver, ast.Call)
            and _last(_name_of(receiver.func)) == "str"
            and isinstance(arg, ast.Call)
            and _last(_name_of(arg.func)) == "str"
            and not any(_is_urlish(a) for a in receiver.args)
            and not any(_is_urlish(a) for a in arg.args))
        if (receiver_pathish or arg_pathish) and (
                both_str_calls
                or (receiver_pathish and arg_pathish)) \
                and not _is_urlish(receiver):
            if text is not None and text.endswith("/"):
                return
            self.add(node, "warning", "path-prefix-check",
                     "string prefix check on paths: "
                     "'/srv/app_evil'.startswith('/srv/app') "
                     "is True, so a sibling directory with a "
                     "matching prefix passes, and '..' or a "
                     "symlink inside the base walks out "
                     "without changing the string -- resolve() "
                     "both paths and check "
                     "Path.is_relative_to(base) (or "
                     "os.path.commonpath) instead")

    def _check_split(self, node, receiver):
        if receiver is None or not node.args:
            return
        text = _str_literal(node.args[0])
        if text in ("/", "\\") and (_is_pathish(receiver)
                                    or _str_literal(receiver)):
            self.add(node, "warning", "path-split-separator",
                     "splitting a path on %r assumes one "
                     "separator: Windows paths use '\\\\', a "
                     "trailing separator yields an empty last "
                     "piece, and '..' pieces survive untouched "
                     "-- use Path(...).parts, .name or .parent"
                     % text)

    def _check_argv0(self, node):
        for sub in ast.walk(node):
            if isinstance(sub, ast.Attribute) and sub.attr == "argv":
                self.add(node, "warning", "argv0-script-dir",
                         "deriving the script directory from "
                         "sys.argv[0]: it is whatever name the "
                         "program was invoked by -- a relative "
                         "path, a bare command found on PATH, "
                         "or '-c' -- so the directory is wrong "
                         "or empty depending on how it was "
                         "launched -- use "
                         "Path(__file__).resolve().parent")
                return

    def _check_named_temp_reopen(self, node):
        for arg in node.args:
            if isinstance(arg, ast.Attribute) and arg.attr == "name":
                owner = _name_of(arg.value)
                if owner in self.named_temp_vars:
                    self.add(node, "warning",
                             "named-tempfile-reopen",
                             "reopening a NamedTemporaryFile by "
                             "name (%s.name): on Windows a file "
                             "opened by NamedTemporaryFile "
                             "cannot be opened again by name "
                             "while it is still open (sharing "
                             "violation), and with the default "
                             "delete=True it vanishes on close "
                             "-- write through the handle you "
                             "have, or pass delete=False and "
                             "clean up yourself" % owner)
                    return

    # -- subscripts and if-guards -----------------------------------

    def visit_Subscript(self, node):
        value = node.value
        listing = None
        if isinstance(value, ast.Call):
            short = _last(_name_of(value.func))
            if short in ("list", "tuple") and value.args and \
                    isinstance(value.args[0], ast.Call):
                # list(path.iterdir())[0]
                short = _last(_name_of(value.args[0].func))
            if short in ("listdir", "scandir", "iterdir", "glob",
                         "rglob", "iglob"):
                listing = short + "()"
        elif isinstance(value, ast.Name) \
                and value.id in self.listing_vars:
            listing = value.id
        if listing:
            self.add(node, "warning", "unsorted-dir-listing",
                     "indexing %s directly: directory listings "
                     "come back in arbitrary, filesystem-"
                     "dependent order (os.listdir, iterdir and "
                     "glob do not sort), so element [0] is a "
                     "different file on another machine or "
                     "after files are added -- sorted(...) "
                     "first if order matters" % listing)
        self.generic_visit(node)

    def visit_If(self, node):
        checked = set()
        for sub in ast.walk(node.test):
            if isinstance(sub, ast.Call):
                short = _last(_name_of(sub.func))
                if short in ("exists", "isfile", "is_file",
                             "isdir", "is_dir", "access"):
                    receiver_name = _name_of(sub.func.value) \
                        if isinstance(sub.func, ast.Attribute) \
                        else None
                    if receiver_name and short in (
                            "exists", "is_file", "is_dir") and \
                            receiver_name not in ("os.path",
                                                  "path", "os"):
                        # Path.exists(): the path is the receiver.
                        # os.path.exists(p): it is the argument.
                        name = receiver_name
                    elif sub.args:
                        name = _name_of(sub.args[0])
                    else:
                        name = None
                    if name:
                        checked.add(name)
        if checked:
            for stmt in node.body + node.orelse:
                for sub in ast.walk(stmt):
                    if not isinstance(sub, ast.Call):
                        continue
                    short = _last(_name_of(sub.func))
                    if short not in ("open", "read_text",
                                     "write_text", "read_bytes",
                                     "write_bytes", "unlink",
                                     "remove", "rmtree", "mkdir"):
                        continue
                    names = {_name_of(a) for a in sub.args}
                    if isinstance(sub.func, ast.Attribute):
                        names.add(_name_of(sub.func.value))
                    hit = checked & {n for n in names if n}
                    if hit:
                        self.add(
                            node, "warning", "exists-then-open",
                            "checking exists()/is_file() on %s "
                            "and then using it anyway: the file "
                            "can be deleted, replaced, or "
                            "symlink-swapped between the check "
                            "and the use (TOCTOU), and exists() "
                            "is False for a broken symlink that "
                            "still occupies the name -- just try "
                            "the operation and handle "
                            "FileNotFoundError / FileExistsError"
                            % sorted(hit)[0])
                        self.generic_visit(node)
                        return
        self.generic_visit(node)


# ------------------------------------------------------------------
# Scanning entry points and CLI
# ------------------------------------------------------------------

SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", "env",
             ".env", "node_modules", ".tox", ".mypy_cache",
             ".pytest_cache", "build", "dist", ".eggs"}


def scan_text(text, filename="<stdin>"):
    """Scan Python source *text* and return a list of Finding.

    A file that does not parse yields one ``syntax-error`` finding
    rather than an exception or a silent skip.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    with open(path, "r", encoding="utf-8",
              errors="replace") as handle:
        return scan_text(handle.read(), filename=path)


def _collect_paths(paths):
    """Expand directories to their *.py files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.lower().endswith(".py"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("path-traps: no *.py files under %s"
                              % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "path-traps: %s: no such file or directory" % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="path-traps",
        description="Scan Python for path-handling mistakes that "
                    "work on your machine and break elsewhere.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="Python files to scan; a directory is "
                             "scanned recursively for *.py, and - "
                             "reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="path-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one Python file, directory, "
                     "or - for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("path-traps: %s: %s" % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2))
    else:
        for finding in all_findings:
            print(finding)
        print("path-traps: %d file(s), %d error(s), %d "
              "warning(s), %d info"
              % (scanned, counts["error"], counts["warning"],
                 counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
