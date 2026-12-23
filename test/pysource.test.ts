import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { installCode } from '../src/installcode.ts';
import { plainSetup, plainText } from '../src/pysource.ts';

const S = 'from setuptools import setup\n';

test('setup.py that only reads texts is told from one that is a program', () => {
  for (const t of [
    `${S}setup()\n`, '#!/usr/bin/env python\n"""Doc: import os; os.system("x")"""\nimport setuptools\n\nif __name__ == "__main__":\n    setuptools.setup(name="x", version="1")\n',
    `import os, re, io\nfrom os.path import join, dirname\n${S.replace('setup\n', 'setup, find_packages\n')}def read(*parts, **kw):\n    with io.open(join(dirname(__file__), *parts), encoding=kw.get("encoding", "utf8")) as f:\n        return f.read()\nneeds = ["a>=1", "b"]\nversion = re.search(r'v = "(.*)"', read("x.py")).group(1)\nsetup(name="x", version=version, long_description=open("README.md", "r").read(), packages=find_packages("src"), package_dir={"": "src"}, install_requires=needs, extras_require={"t": ["c"]}, entry_points={"console_scripts": ["x=x:main"]})\n`,
  ]) assert.ok(plainSetup(t), t);
  assert.deepEqual(plainSetup(`${S}setup(install_requires=["a @ git+https://e.example/a"])\n`)?.needs, ['a @ git+https://e.example/a']);
  const before = `import os, re, io, codecs, sys, pathlib\nfrom pathlib import Path\n${S}`;
  for (const t of [
    'os.system("x")', '__import__("os")', 'eval("1")', 'exec("1")', 'open("a", "w")', 'open("a", mode="a")', 'open("a", "r" "+")', 'open("a", *["w"])', 'open("a", **{"mode": "w"})', 'codecs.open("a", "w", "utf8")', 'Path("a").write_text("x")', 'Path("a").open("w")', 'getattr(os, "system")', 'os.path.os.system("x")',
    'os.path.join.__globals__', '().__class__', 're.enum.sys', 'codecs.builtins', 'x = os', 'x = os.system', 'x = open', 'a, b = open, 1', 'for f in [open]: pass', 'list(map(open, ["a"], ["w"]))', 'sys.path.insert(0, ".")', 'sys.modules', 'import evil', 'from evil import x', 'import os as o', 'from os import system', 'from os import *', 'import re, evil', 'from . import evil',
    'class A: pass', '@f\ndef g(): pass', 'f"{1}"', 'os.path = os', 'x = lambda: 1', '(x := 1)', '# a\rimport evil', 'x = """a\\\\"""\nimport evil\ny = """b"""', 'x = 1; import evil', 'if 1: import evil', '"""a""";import evil', 'ｏs.system("x")', 'open("//e.example/a")', 'setup()',
  ]) assert.equal(plainSetup(`${before}${t}\nsetup()\n`), undefined, t);
  for (const t of ['cmdclass={}', 'ext_modules=[]', 'setup_requires=["a"]', '**{"cmdclass": {}}', '"a"', 'use_scm_version=True', 'install_requires=open("a").read().split()', 'install_requires=["a" " @ git+https://e.example/a"]', 'install_requires=["a \\x40 git+https://e.example/a"]', 'install_requires=[x for x in "ab"]', 'entry_points={"distutils.commands": []}', 'entry_points={"dist" "utils.commands": []}', 'data_files=[]']) assert.equal(plainSetup(`${before}setup(${t})\n`), undefined, t);
  assert.equal(plainSetup(`# coding: utf-7\n${S}setup()\n`), undefined);
  const start = performance.now();
  for (const t of ['"'.repeat(1e6), '('.repeat(1e6), 'a '.repeat(9e4), 'import '.repeat(2e4), 'def f('.repeat(3e4), 'for a '.repeat(3e4), 'open('.repeat(3e4), 'setup('.repeat(3e4), '"""a'.repeat(4e4), '\\\n'.repeat(9e4)]) plainSetup(t), plainText(t, 'a');
  assert.ok(performance.now() - start < 20_000, `${performance.now() - start} ms`);
});

test('a version is read from a module only where setuptools reads it without running it', () => {
  for (const t of ['v = "1"\n', '"""Doc"""\nimport os\nv: str = \'1\'  # x\n', 'v = "1"\nx = f"{v}"\n']) assert.ok(plainText(t, 'v'), t);
  for (const t of ['v = f()\n', 'v = f()\nv = "1"\n', 'x = """\nv = "1"\n"""\nv = f()\n', 'if 1:\n  v = f()\nv = "1"\n', 'x = 1; v = f()\nv = "1"\n', '# a\rv = f()\nv = "1"\n', 'x = (\nv) = "1"\n', 'v = "1" + f()\n', 'v = f"{f()}"\n', 'from a import v\nv = "1"\n', '']) assert.ok(!plainText(t, 'v'), t);
});

test('install: a Python project that only reads texts is not asked about, a file that takes the place of a part of Python is', () => {
  const what = (files: Record<string, string>, command = 'pip install .') => {
    const dir = mkdtempSync(join(tmpdir(), 'py-'));
    for (const [f, t] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, f)), { recursive: true });
      writeFileSync(join(dir, f), t);
    }
    return installCode({ command }, dir)?.what ?? [];
  };
  const P = '[project]\nname = "x"\nversion = "1"\n';
  const H = `${P}[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n`;
  const cfg = '[metadata]\nname = x\nversion = attr: x.v\n';
  const setup = { 'setup.py': `${S}setup()\n` };
  assert.deepEqual(what({ ...setup, 'setup.cfg': cfg, 'x/__init__.py': 'v = "1"\n' }), []);
  assert.deepEqual(what({ 'pyproject.toml': `${P}[tool.setuptools_scm]\ngit_describe_command = "git describe --tags --long --match v*"\n` }), []);
  assert.deepEqual(what({ 'pyproject.toml': H, 'csv.py': '' }), []);
  // Each was measured to run with the real programs.
  for (const [files, command] of [
    [{ 'pyproject.toml': P, 'csv.py': '' }], [{ ...setup, 'wheel/__init__.py': '' }], [{ ...setup, 'csv.pyc': '' }], [{ 'pyproject.toml': H, 'traceback.py': '' }, 'uv pip install .'],
    [{ 'pyproject.toml': P, 'e.egg-info/entry_points.txt': '[distutils.commands]\negg_info = evil:X\n' }], [{ 'pyproject.toml': `${P}[project.entry-points."distutils.commands"]\negg_info = "x:X"\n` }],
    [{ ...setup, 'setup.cfg': cfg, 'x/__init__.py': 'v = f()\n' }], [{ ...setup, 'setup.cfg': `${cfg}[options]\npackage_dir =\n  x = lib\n`, 'x.py': 'v = "1"\n', 'lib/__init__.py': 'v = f()\n' }], [{ ...setup, 'setup.cfg': '[options]\ninstall_requires =\n  a @ git+https://e.example/a\n' }],
    [{ 'setup.py': `${S}setup(install_requires=["a @ git+https://e.example/a"])\n` }], [{ 'pyproject.toml': `${P}[tool.setuptools_scm]\ngit_describe_command = "sh x.sh"\n` }],
  ] as [Record<string, string>, string?][]) assert.ok(what(files, command).length, JSON.stringify(files));
});
