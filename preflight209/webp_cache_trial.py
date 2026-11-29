"""Exercise the pinned Chromium WebP cache miss and hit in the ordinary close/restore trial."""
import ast
import base64
import hashlib
import json
import logging
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
from urllib.request import urlopen

import retained209
import webp_cache_key as key

LIBWEBP = ('webmproject/libwebp', '68dd1c3040d500f56fe7ffb754b1813fb64b5887', '417b4b67236ffb1982ed36d229a5053be7492e10')
LIBPNG = ('pnggroup/libpng', 'ea127968204cc5d10f3fc9250c306b9e8cbd9b80', '0724283e7caef7e9f1ce75d51f41bf7ef99280f4')
VERSION = b'1.6.0\nlibsharpyuv: 0.4.2\n'
PNG = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAIAAAABCAIAAAB7QOjdAAAAD0lEQVR4nGPgNYwwTmYEAAQKAS5ATt9CAAAAAElFTkSuQmCC')
WEBP_SHA = '773be4fa824ed54d16b6c9ac1c7c6b6431f1458f4d3938ffe5df86c31961cf24'
CACHE = Path('obj/android-webp-cache')
NAME = hashlib.sha1(PNG).hexdigest() + '-' + hashlib.sha256(VERSION.rstrip()).hexdigest() + '--m6-q100-lossless'


def verify(out):
    path = out / CACHE / NAME
    retained209.require(path.is_file() and not path.is_symlink() and path.stat().st_mode & 0o7777 == 0o600
                        and hashlib.sha256(path.read_bytes()).hexdigest() == WEBP_SHA,
                        'Missing or altered pinned WebP cache sample')
    print('R209_WEBP_CACHE_SAMPLE sha256=' + WEBP_SHA, flush=True)


def exercise(source_bytes, binary, out, scratch):
    """Run the two complete upstream functions. The single-image pool executes synchronously."""
    if hashlib.sha256(source_bytes).hexdigest() != key.ORIGINAL:
        raise ValueError('Unexpected Chromium WebP generator')
    if subprocess.check_output([binary, '-version']) != VERSION:
        raise ValueError('Unexpected pinned cwebp version bytes')
    source = scratch / key.GENERATOR
    source.parent.mkdir(parents=True)
    source.write_bytes(source_bytes)
    png = scratch / 'trial.png'
    png.write_bytes(PNG)

    def convert(cache):
        selected = {'_ConvertToWebP', '_ConvertToWebPSingle'}
        parsed = ast.parse(source.read_bytes())
        functions = [n for n in parsed.body if isinstance(n, ast.FunctionDef) and n.name in selected]
        if len(functions) != 2:
            raise ValueError('Missing pinned Chromium WebP functions')
        calls = []

        def one_image(fn, rows, **kwargs):
            results = [fn(*row, **kwargs) for row in rows]
            calls.extend(hit for _, _, hit in results)
            return results

        namespace = dict(os=os, hashlib=hashlib, logging=logging, subprocess=subprocess, tempfile=tempfile,
                         build_utils=SimpleNamespace(MakeDirectory=lambda p: Path(p).mkdir(parents=True, exist_ok=True)),
                         parallel=SimpleNamespace(BulkForkAndCall=one_image))
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(source), 'exec'), namespace)
        result = namespace['_ConvertToWebP'](str(binary), [str(png)], str(cache))
        return Path(result[str(png)]), calls

    old, old_hits = convert(scratch / 'old')
    if old_hits != [False] or '\\n' not in old.name:
        raise ValueError('Original miss did not reproduce the escaped version output')
    try:
        retained209.member_path('out/Bare/' + (CACHE / old.name).as_posix(), old.stat().st_mode)
    except ValueError as error:
        if 'invalid character or path length' not in str(error):
            raise
    else:
        raise ValueError('Original cache name escaped strict rejection')

    key.apply(scratch)
    key.apply(scratch)
    target, miss = convert(out / CACHE)
    warm_target, hit = convert(out / CACHE)
    if miss != [False] or hit != [True] or target != warm_target or target.name != NAME:
        raise ValueError('Changed cache missed its cold/hit controls')
    if target.read_bytes() != old.read_bytes():
        raise ValueError('The cache key changed image bytes')
    verify(out)
    print('R209_WEBP_GENERATOR old_rejected=1 cold=1 warm_hit=1 equal_webp=1', flush=True)


def checkout(scratch, origin, commit, tree):
    repo = scratch / origin.split('/')[1]
    subprocess.run(['git', 'init', '--quiet', str(repo)], check=True)
    git = ['git', '-C', str(repo)]
    subprocess.run([*git, 'fetch', '--quiet', '--depth=1', '--no-tags',
                    'https://github.com/' + origin + '.git', commit], check=True, timeout=100)
    subprocess.run([*git, 'checkout', '--quiet', '--detach', commit], check=True)
    actual = subprocess.check_output([*git, 'rev-parse', 'HEAD', 'HEAD^{tree}'], text=True).splitlines()
    if actual != [commit, tree]:
        raise ValueError('Unexpected pinned WebP trial source tree')
    return repo


def produce(out):
    lock = json.loads(Path(__file__).with_name('upstream-lock.json').read_bytes())
    url = 'https://raw.githubusercontent.com/chromium/chromium/' + lock['chromium_commit'] + '/' + key.GENERATOR
    with tempfile.TemporaryDirectory(prefix='r209-webp-') as tmp:
        scratch = Path(tmp)
        with urlopen(url, timeout=45) as stream:
            source = stream.read(1024 * 1024)
        if hashlib.sha256(source).hexdigest() != key.ORIGINAL:
            raise ValueError('Unexpected pinned Chromium WebP trial source')
        # The hosted image provides zlib development files, but only the libpng runtime.
        # Link the fixed PNG reader statically without modifying system packages.
        png = checkout(scratch, *LIBPNG)
        subprocess.run(['make', '--silent', '-C', str(png), '-f', 'scripts/makefile.linux', '-j2', 'libpng.a'],
                       check=True, timeout=180, stdout=subprocess.DEVNULL)
        webp = checkout(scratch, *LIBWEBP)
        subprocess.run(['make', '--silent', '-C', str(webp), '-f', 'makefile.unix', '-j2',
                        'EXTRA_FLAGS=-DWEBP_HAVE_PNG -I' + str(png), 'CWEBP_LIBS=' + str(png/'libpng.a') + ' -lz',
                        'examples/cwebp'], check=True, timeout=180, stdout=subprocess.DEVNULL)
        exercise(source, webp / 'examples/cwebp', out, scratch)
