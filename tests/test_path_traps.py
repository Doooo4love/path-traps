import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from path_traps import main, scan_file, scan_text  # noqa: E402


def codes(source):
    return [f.code for f in scan_text(source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class JoinAbsoluteDiscards(unittest.TestCase):
    def test_literal_absolute_segment(self):
        self.assertIn("join-absolute-discards", codes(
            "os.path.join(base, '/etc/passwd')"))

    def test_third_segment_absolute(self):
        self.assertIn("join-absolute-discards", codes(
            "os.path.join(base, 'sub', '/etc/passwd')"))

    def test_bare_join_imported(self):
        self.assertIn("join-absolute-discards", codes(
            "join(base_dir, '/users')"))

    def test_relative_segment_ok(self):
        self.assertNotIn("join-absolute-discards", codes(
            "os.path.join(base, 'users', name)"))

    def test_string_join_not_flagged(self):
        self.assertNotIn("join-absolute-discards", codes(
            "'/'.join(parts)"))


class PathDivAbsolute(unittest.TestCase):
    def test_path_div_absolute(self):
        self.assertIn("path-div-absolute", codes(
            "p = Path(base) / '/etc/passwd'"))

    def test_path_var_div_absolute(self):
        self.assertIn("path-div-absolute", codes(
            "p = base_dir / '/reports/today.txt'"))

    def test_joinpath_absolute(self):
        self.assertIn("path-div-absolute", codes(
            "p = base_dir.joinpath('/etc/passwd')"))

    def test_relative_div_ok(self):
        self.assertNotIn("path-div-absolute", codes(
            "p = Path(base) / 'data.csv'"))

    def test_numeric_division_ok(self):
        self.assertNotIn("path-div-absolute", codes("x = a / 2"))


class HardcodedPaths(unittest.TestCase):
    def test_users_home(self):
        self.assertIn("hardcoded-home-path", codes(
            "data_path = '/Users/alice/project/data.csv'"))

    def test_linux_home(self):
        self.assertIn("hardcoded-home-path", codes(
            "config_path = '/home/alice/.config/app.toml'"))

    def test_windows_home(self):
        self.assertIn("hardcoded-home-path", codes(
            r"data_path = 'C:\\Users\\alice\\data.csv'"))

    def test_tmp_literal(self):
        self.assertIn("hardcoded-tmp-path", codes(
            "log_path = '/tmp/myapp.log'"))

    def test_tmp_in_open(self):
        self.assertIn("hardcoded-tmp-path", codes(
            "f = open('/tmp/out.txt', 'w', encoding='utf-8')"))

    def test_printed_home_not_flagged(self):
        self.assertNotIn("hardcoded-home-path", codes(
            "print('/Users/alice/project/data.csv')"))

    def test_system_path_not_flagged(self):
        self.assertNotIn("hardcoded-home-path", codes(
            "config_path = '/etc/myapp/config.toml'"))


class BackslashSeparator(unittest.TestCase):
    def test_backslash_path(self):
        self.assertIn("windows-backslash-separator", codes(
            r"config_path = 'config\\settings.yaml'"))

    def test_backslash_in_open(self):
        self.assertIn("windows-backslash-separator", codes(
            r"f = open('data\\input.csv', encoding='utf-8')"))

    def test_forward_slash_ok(self):
        self.assertNotIn("windows-backslash-separator", codes(
            "config_path = 'config/settings.yaml'"))

    def test_regex_not_flagged(self):
        self.assertNotIn("windows-backslash-separator", codes(
            r"pattern = '\\d+\\.\\d+'"))


class PathStringConcat(unittest.TestCase):
    def test_slash_concat(self):
        self.assertIn("path-string-concat", codes(
            "p = base_dir + '/' + filename"))

    def test_trailing_slash_concat(self):
        self.assertIn("path-string-concat", codes(
            "p = base_dir + '/data/' + filename"))

    def test_fstring_path(self):
        self.assertIn("path-string-concat", codes(
            "p = f'{base_dir}/data/{filename}'"))

    def test_url_concat_not_flagged(self):
        self.assertNotIn("path-string-concat", codes(
            "u = 'https://example.com/' + slug"))

    def test_plain_concat_ok(self):
        self.assertNotIn("path-string-concat", codes(
            "msg = 'hello ' + name"))

    def test_join_ok(self):
        self.assertNotIn("path-string-concat", codes(
            "p = os.path.join(base_dir, filename)"))


class PathTraversalJoin(unittest.TestCase):
    def test_user_filename_join(self):
        self.assertIn("path-traversal-join", codes(
            "p = os.path.join(base, user_filename)"))

    def test_upload_name_div(self):
        self.assertIn("path-traversal-join", codes(
            "p = base_dir / uploaded_name"))

    def test_dotdot_literal_join(self):
        self.assertIn("path-traversal-join", codes(
            "p = os.path.join(base, '../secret.txt')"))

    def test_dotdot_concat(self):
        self.assertIn("path-traversal-join", codes(
            "p = base_dir + '/../' + filename"))

    def test_plain_filename_ok(self):
        self.assertNotIn("path-traversal-join", codes(
            "p = os.path.join(base, filename)"))


class RelativePathCwd(unittest.TestCase):
    def test_open_relative_file(self):
        self.assertIn("relative-path-cwd", codes(
            "f = open('data.csv', encoding='utf-8')"))

    def test_open_relative_dir(self):
        self.assertIn("relative-path-cwd", codes(
            "f = open('data/input.csv', encoding='utf-8')"))

    def test_read_csv_relative(self):
        self.assertIn("relative-path-cwd", codes(
            "df = pd.read_csv('data.csv')"))

    def test_path_read_text_relative(self):
        self.assertIn("relative-path-cwd", codes(
            "text = Path('config.yaml').read_text(encoding='utf-8')"))

    def test_absolute_open_ok(self):
        self.assertNotIn("relative-path-cwd", codes(
            "f = open('/etc/hosts', encoding='utf-8')"))

    def test_anchored_path_ok(self):
        self.assertNotIn("relative-path-cwd", codes(
            "p = Path(__file__).resolve().parent / 'data.csv'"))


class UnexpandedTilde(unittest.TestCase):
    def test_tilde_open(self):
        self.assertIn("unexpanded-tilde-or-env", codes(
            "f = open('~/notes.txt', encoding='utf-8')"))

    def test_tilde_path(self):
        self.assertIn("unexpanded-tilde-or-env", codes(
            "p = Path('~/notes.txt')"))

    def test_dollar_home(self):
        self.assertIn("unexpanded-tilde-or-env", codes(
            "config_path = '$HOME/.config/app.toml'"))

    def test_expanduser_ok(self):
        self.assertNotIn("unexpanded-tilde-or-env", codes(
            "p = os.path.expanduser('~/notes.txt')"))

    def test_path_home_ok(self):
        self.assertNotIn("unexpanded-tilde-or-env", codes(
            "p = Path.home() / 'notes.txt'"))


class Argv0ScriptDir(unittest.TestCase):
    def test_dirname_argv0(self):
        self.assertIn("argv0-script-dir", codes(
            "d = os.path.dirname(sys.argv[0])"))

    def test_path_argv0_parent(self):
        self.assertIn("argv0-script-dir", codes(
            "d = Path(sys.argv[0]).parent"))

    def test_file_parent_ok(self):
        self.assertNotIn("argv0-script-dir", codes(
            "d = Path(__file__).resolve().parent"))


class SuffixChecks(unittest.TestCase):
    def test_endswith_extension(self):
        self.assertIn("suffix-endswith-case", codes(
            "if filename.endswith('.txt'): pass"))

    def test_suffix_equals_lower(self):
        self.assertIn("suffix-endswith-case", codes(
            "if p.suffix == '.txt': pass"))

    def test_case_sensitive_name(self):
        self.assertIn("suffix-endswith-case", codes(
            "if filename == 'README.md': pass"))

    def test_lower_endswith_ok(self):
        self.assertNotIn("suffix-endswith-case", codes(
            "if filename.lower().endswith('.txt'): pass"))

    def test_suffix_lower_ok(self):
        self.assertNotIn("suffix-endswith-case", codes(
            "if p.suffix.lower() == '.txt': pass"))

    def test_suffix_multi_dot(self):
        self.assertIn("suffix-multi-dot", codes(
            "if p.suffix == '.tar.gz': pass"))

    def test_with_suffix_multi_dot(self):
        self.assertIn("suffix-multi-dot", codes(
            "q = p.with_suffix('.tar.gz')"))

    def test_with_suffix_no_dot(self):
        self.assertIn("with-suffix-no-dot", codes(
            "q = p.with_suffix('bak')"))

    def test_with_suffix_dot_ok(self):
        self.assertNotIn("with-suffix-no-dot", codes(
            "q = p.with_suffix('.bak')"))

    def test_with_suffix_empty_ok(self):
        self.assertNotIn("with-suffix-no-dot", codes(
            "q = p.with_suffix('')"))


class GlobRules(unittest.TestCase):
    def test_double_star_no_recursive(self):
        self.assertIn("glob-double-star-not-recursive", codes(
            "files = glob.glob('src/**/*.py')"))

    def test_double_star_recursive_ok(self):
        self.assertNotIn("glob-double-star-not-recursive", codes(
            "files = glob.glob('src/**/*.py', recursive=True)"))

    def test_plain_glob_ok(self):
        self.assertNotIn("glob-double-star-not-recursive", codes(
            "files = glob.glob('src/*.py')"))

    def test_path_glob_absolute(self):
        self.assertIn("path-glob-absolute", codes(
            "files = Path(base).glob('/etc/*.conf')"))

    def test_path_rglob_absolute(self):
        self.assertIn("path-glob-absolute", codes(
            "files = base_dir.rglob('/etc/*.conf')"))

    def test_path_glob_relative_ok(self):
        self.assertNotIn("path-glob-absolute", codes(
            "files = base_dir.glob('*.conf')"))

    def test_path_glob_double_star_ok(self):
        self.assertNotIn("glob-double-star-not-recursive", codes(
            "files = base_dir.glob('**/*.py')"))


class UnsortedListing(unittest.TestCase):
    def test_listdir_index(self):
        self.assertIn("unsorted-dir-listing", codes(
            "first = os.listdir(out_dir)[0]"))

    def test_iterdir_index(self):
        self.assertIn("unsorted-dir-listing", codes(
            "first = list(base_dir.iterdir())[0]"))

    def test_listing_variable_index(self):
        self.assertIn("unsorted-dir-listing", codes(
            "names = os.listdir(out_dir)\nfirst = names[0]"))

    def test_sorted_listdir_ok(self):
        self.assertNotIn("unsorted-dir-listing", codes(
            "first = sorted(os.listdir(out_dir))[0]"))

    def test_plain_list_index_ok(self):
        self.assertNotIn("unsorted-dir-listing", codes(
            "first = items[0]"))


class ExistsThenOpen(unittest.TestCase):
    def test_os_path_exists_then_open(self):
        self.assertIn("exists-then-open", codes(
            "if os.path.exists(file_path):\n"
            "    data = open(file_path, encoding='utf-8')"))

    def test_path_exists_then_read(self):
        self.assertIn("exists-then-open", codes(
            "if config_path.exists():\n"
            "    text = config_path.read_text(encoding='utf-8')"))

    def test_exists_other_file_ok(self):
        self.assertNotIn("exists-then-open", codes(
            "if os.path.exists(other_path):\n"
            "    data = open(file_path, encoding='utf-8')"))

    def test_try_open_ok(self):
        self.assertNotIn("exists-then-open", codes(
            "try:\n"
            "    data = open(file_path, encoding='utf-8')\n"
            "except FileNotFoundError:\n"
            "    data = None"))


class MkdirRules(unittest.TestCase):
    def test_path_mkdir_bare(self):
        self.assertIn("mkdir-no-exist-ok", codes("out_dir.mkdir()"))

    def test_path_mkdir_parents_only(self):
        self.assertIn("mkdir-no-exist-ok", codes(
            "out_dir.mkdir(parents=True)"))

    def test_makedirs_bare(self):
        self.assertIn("mkdir-no-exist-ok", codes(
            "os.makedirs(out_dir)"))

    def test_mkdir_exist_ok(self):
        self.assertNotIn("mkdir-no-exist-ok", codes(
            "out_dir.mkdir(parents=True, exist_ok=True)"))

    def test_makedirs_exist_ok(self):
        self.assertNotIn("mkdir-no-exist-ok", codes(
            "os.makedirs(out_dir, exist_ok=True)"))


class DestructivePaths(unittest.TestCase):
    def test_rmtree_variable(self):
        self.assertIn("destructive-path-variable", codes(
            "shutil.rmtree(target_dir)"))

    def test_rmtree_user_path_is_error(self):
        findings = scan_text("shutil.rmtree(user_path)")
        hit = [f for f in findings
               if f.code == "destructive-path-variable"]
        self.assertEqual(hit[0].severity, "error")

    def test_rmtree_root_literal(self):
        self.assertIn("destructive-path-variable", codes(
            "shutil.rmtree('/')"))

    def test_remove_user_file(self):
        self.assertIn("destructive-path-variable", codes(
            "os.remove(user_filename)"))

    def test_rmtree_literal_subdir_ok(self):
        self.assertNotIn("destructive-path-variable", codes(
            "shutil.rmtree('build/output')"))


class TempfileRules(unittest.TestCase):
    def test_mktemp(self):
        self.assertIn("mktemp-race", codes(
            "name = tempfile.mktemp()"))

    def test_mkstemp_ok(self):
        self.assertNotIn("mktemp-race", codes(
            "fd, name = tempfile.mkstemp()"))

    def test_named_temp_reopen(self):
        self.assertIn("named-tempfile-reopen", codes(
            "handle = NamedTemporaryFile()\n"
            "again = open(handle.name, encoding='utf-8')"))

    def test_named_temp_handle_ok(self):
        self.assertNotIn("named-tempfile-reopen", codes(
            "with NamedTemporaryFile() as handle:\n"
            "    handle.write(b'data')"))


class WindowsInvalidName(unittest.TestCase):
    def test_reserved_con(self):
        self.assertIn("windows-invalid-name", codes(
            "p = Path('CON.txt')"))

    def test_reserved_nul(self):
        self.assertIn("windows-invalid-name", codes(
            "output_path = 'results/NUL'"))

    def test_trailing_dot(self):
        self.assertIn("windows-invalid-name", codes(
            "p = Path('report.')"))

    def test_trailing_space(self):
        self.assertIn("windows-invalid-name", codes(
            "p = Path('report.txt ')"))

    def test_invalid_char(self):
        self.assertIn("windows-invalid-name", codes(
            "p = Path('a<b>.txt')"))

    def test_normal_name_ok(self):
        self.assertNotIn("windows-invalid-name", codes(
            "p = Path('report-2026.txt')"))

    def test_glob_star_ok(self):
        self.assertNotIn("windows-invalid-name", codes(
            "files = base_dir.glob('*.txt')"))


class PrefixAndSeparator(unittest.TestCase):
    def test_str_prefix_check(self):
        self.assertIn("path-prefix-check", codes(
            "if str(file_path).startswith(str(base_dir)): pass"))

    def test_path_var_prefix_check(self):
        self.assertIn("path-prefix-check", codes(
            "if file_path.startswith(base_dir): pass"))

    def test_abspath_prefix_check(self):
        self.assertIn("path-prefix-check", codes(
            "if os.path.abspath(file_path).startswith(base_dir):"
            " pass"))

    def test_url_prefix_not_flagged(self):
        self.assertNotIn("path-prefix-check", codes(
            "if next_url.startswith('https://example.com/'): pass"))

    def test_split_on_slash(self):
        self.assertIn("path-split-separator", codes(
            "name = file_path.split('/')[-1]"))

    def test_basename_trailing_slash(self):
        self.assertIn("path-split-separator", codes(
            "name = os.path.basename('a/b/')"))

    def test_parts_ok(self):
        self.assertNotIn("path-split-separator", codes(
            "name = Path(file_path).name"))

    def test_slash_in_path(self):
        self.assertIn("separator-assumption", codes(
            "if '/' in file_path: pass"))

    def test_endswith_slash_dir_check(self):
        self.assertIn("separator-assumption", codes(
            "if file_path.endswith('/'): pass"))

    def test_startswith_slash_abs_check(self):
        self.assertIn("separator-assumption", codes(
            "if file_path.startswith('/'): pass"))

    def test_is_absolute_ok(self):
        self.assertNotIn("separator-assumption", codes(
            "if Path(file_path).is_absolute(): pass"))


class BytesStrMix(unittest.TestCase):
    def test_join_mixed_literals(self):
        self.assertIn("bytes-str-path-mix", codes(
            "p = os.path.join('a', b'b')"))

    def test_path_div_bytes(self):
        self.assertIn("bytes-str-path-mix", codes(
            "p = Path(base) / b'data.csv'"))

    def test_join_all_str_ok(self):
        self.assertNotIn("bytes-str-path-mix", codes(
            "p = os.path.join('a', 'b')"))


class OpenEncoding(unittest.TestCase):
    def test_open_no_encoding_info(self):
        findings = scan_text("f = open(some_path)")
        hit = [f for f in findings if f.code == "open-no-encoding"]
        self.assertEqual(hit[0].severity, "info")

    def test_read_text_no_encoding(self):
        self.assertIn("open-no-encoding", codes(
            "text = config_path.read_text()"))

    def test_open_with_encoding_ok(self):
        self.assertNotIn("open-no-encoding", codes(
            "f = open(some_path, encoding='utf-8')"))

    def test_open_binary_ok(self):
        self.assertNotIn("open-no-encoding", codes(
            "f = open(some_path, 'rb')"))


class SyntaxErrorRule(unittest.TestCase):
    def test_syntax_error_reported(self):
        findings = scan_text("def broken(:\n")
        self.assertEqual([f.code for f in findings],
                         ["syntax-error"])
        self.assertEqual(findings[0].severity, "error")

    def test_clean_code_no_findings(self):
        self.assertEqual(codes(
            "from pathlib import Path\n"
            "p = Path(__file__).resolve().parent / 'data.csv'\n"
            "text = p.read_text(encoding='utf-8')\n"), [])


class Cli(unittest.TestCase):
    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_clean_file_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "ok.py", "x = 1\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 0)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_warning_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py",
                              "name = tempfile.mktemp()\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 1)
        self.assertIn("mktemp-race", out)

    def test_info_only_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "info.py", "f = open(p)\n")
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 0)
        self.assertIn("open-no-encoding", out)

    def test_missing_file_exit_2(self):
        rc, _, err = run_cli(["/nonexistent/nope.py"])
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_no_args_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(ctx.exception.code, 2)

    def test_stdin(self):
        rc, out, _ = run_cli(["-"], stdin_text="x = mktemp()\n")
        self.assertEqual(rc, 1)
        self.assertIn("<stdin>:1:", out)

    def test_json_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py",
                              "name = tempfile.mktemp()\n")
            rc, out, _ = run_cli(["--format", "json", path])
        payload = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["summary"]["error"], 1)
        self.assertEqual(payload["findings"][0]["code"],
                         "mktemp-race")

    def test_directory_recursion_skips_junk(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, "pkg/a.py", "x = mktemp()\n")
            self.write(tmp, "pkg/__pycache__/b.py", "x = mktemp()\n")
            self.write(tmp, ".venv/c.py", "x = mktemp()\n")
            self.write(tmp, ".git/d.py", "x = mktemp()\n")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(rc, 1)
        self.assertIn("1 file(s)", out)

    def test_empty_directory_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = run_cli([tmp])
        self.assertEqual(rc, 2)
        self.assertIn("no *.py files", err)

    def test_scan_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write(tmp, "bad.py", "x = mktemp()\n")
            findings = scan_file(path)
        self.assertEqual([f.code for f in findings], ["mktemp-race"])
        self.assertEqual(findings[0].file, path)

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
