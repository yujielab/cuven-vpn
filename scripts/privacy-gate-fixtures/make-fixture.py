"""Builds the privacy gate's fixtures: a compliant IPA and source tree (good.json, src/) and one variant per
must-fail case (cases.json), each a small change that the gate must catch.

The executables are synthetic 64-bit arm64 Mach-O files carrying only what the gate reads: undefined symbols in
LC_SYMTAB, more imports in LC_DYLD_CHAINED_FIXUPS (format 1) and an __objc_methname section. The app's is thin,
the extension's is a universal file with one slice, so both of the gate's container paths are exercised. The
manifests are the repository's own ios/App and ios/Tunnel PrivacyInfo.xcprivacy, so the fixture run also checks
the committed manifests against the symbols a real build imports (those of the stage 8 build, which a stage 11
build shares for these categories).

Usage: python3 -I make-fixture.py REPO FIXTURES OUT
Writes OUT/<case>/Cuven.ipa, OUT/<case>/src/ and OUT/cases.tsv (case, expected text).
"""
import copy
import json
import os
import plistlib
import shutil
import struct
import sys
import zipfile

REPO, FIXTURES, OUT = sys.argv[1:4]


def macho(symtab_imports, chained_imports, selectors):
    """A minimal MH_EXECUTE for arm64."""
    meth = b''.join(s.encode() + b'\0' for s in selectors) or b'\0'
    strtab = b'\0' + b''.join(s.encode() + b'\0' for s in symtab_imports)
    nlist, strx = b'', 1
    for s in symtab_imports:
        nlist += struct.pack('<IBBHQ', strx, 0x01, 0, 0, 0)  # N_UNDF | N_EXT
        strx += len(s.encode()) + 1
    pool = b'\0' + b''.join(s.encode() + b'\0' for s in chained_imports)
    entries, offset = b'', 1
    for s in chained_imports:
        entries += struct.pack('<I', 1 | (offset << 9))  # lib ordinal 1, not weak, name offset
        offset += len(s.encode()) + 1
    starts = struct.pack('<I', 0)  # dyld_chained_starts_in_image with no segments
    fixups = struct.pack('<7I', 0, 28, 28 + len(starts), 28 + len(starts) + len(entries), len(chained_imports), 1, 0)
    fixups += starts + entries + pool

    seg_size, symtab_size, chained_size = 72 + 80, 24, 16
    ncmds = 3 if chained_imports else 2
    sizeofcmds = seg_size + symtab_size + (chained_size if chained_imports else 0)
    meth_off = 32 + sizeofcmds
    sym_off = meth_off + len(meth)
    str_off = sym_off + len(nlist)
    fix_off = str_off + len(strtab)
    out = struct.pack('<IiiIIIII', 0xfeedfacf, 0x0100000c, 0, 2, ncmds, sizeofcmds, 0, 0)
    out += struct.pack('<II16sQQQQiiII', 0x19, seg_size, b'__TEXT', 0, len(meth), meth_off, len(meth), 5, 5, 1, 0)
    out += struct.pack('<16s16sQQIIIIIIII', b'__objc_methname', b'__TEXT', 0, len(meth), meth_off, 0, 0, 0, 2, 0, 0, 0)
    out += struct.pack('<IIIIII', 0x2, symtab_size, sym_off, len(symtab_imports), str_off, len(strtab))
    if chained_imports:
        out += struct.pack('<IIII', 0x80000034, chained_size, fix_off, len(fixups))
    return out + meth + nlist + strtab + (fixups if chained_imports else b'')


def universal(thin):
    """A fat file with one arm64 slice at a 16 KiB boundary."""
    header = struct.pack('>II', 0xcafebabe, 1) + struct.pack('>iiIII', 0x0100000c, 0, 16384, len(thin), 14)
    return header + b'\0' * (16384 - len(header)) + thin


def bundle_files(spec, root, fat):
    files = {}
    info = dict(spec['info'])
    files[root + 'Info.plist'] = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
    exe = macho(spec['imports'], spec.get('chained', []), spec['selectors'])
    files[root + info['CFBundleExecutable']] = universal(exe) if fat else exe
    if spec.get('manifest') is not None:
        files[root + 'PrivacyInfo.xcprivacy'] = plistlib.dumps(spec['manifest'], fmt=plistlib.FMT_XML)
    return files


def load_manifest(rel):
    with open(os.path.join(REPO, rel), 'rb') as f:
        return plistlib.load(f)


def build(case, spec, ops):
    spec = copy.deepcopy(spec)
    extra_files, zip_entries = {}, {}
    src = os.path.join(OUT, case, 'src')
    shutil.copytree(os.path.join(FIXTURES, 'src'), src)
    for op in ops:
        kind = op['op']
        b = spec.get(op.get('bundle', ''), None)
        if kind == 'import+':
            b['chained' if op.get('chained') else 'imports'].append(op['symbol'])
        elif kind == 'import-':
            b['imports'] = [s for s in b['imports'] if s not in op['symbols']]
            b['chained'] = [s for s in b.get('chained', []) if s not in op['symbols']]
        elif kind == 'selector+':
            b['selectors'].append(op['selector'])
        elif kind == 'selector-':
            b['selectors'] = [s for s in b['selectors'] if s != op['selector']]
        elif kind == 'manifest':
            b['manifest'].update(op['set'])
        elif kind == 'manifest-reasons':
            for entry in b['manifest']['NSPrivacyAccessedAPITypes']:
                if entry['NSPrivacyAccessedAPIType'] == op['category']:
                    entry['NSPrivacyAccessedAPITypeReasons'] = op['reasons']
        elif kind == 'no-manifest':
            b['manifest'] = None
        elif kind == 'info':
            b['info'].update(op['set'])
        elif kind == 'file':
            extra_files['Payload/Cuven.app/' + op['path']] = op.get('text', 'x').encode()
        elif kind == 'zip-entry':
            zip_entries[op['path']] = b'x'
        elif kind == 'source':
            path = os.path.join(src, op['path'])
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'a', encoding='utf-8') as f:
                f.write('\n' + op['text'] + '\n')
        elif kind == 'source-delete':
            os.remove(os.path.join(src, op['path']))
        else:
            raise SystemExit('unknown op %r in case %s' % (kind, case))
    files = bundle_files(spec['app'], 'Payload/Cuven.app/', fat=False)
    files.update(bundle_files(spec['extension'], 'Payload/Cuven.app/PlugIns/%s/' % spec['extension']['name'], fat=True))
    files.update(extra_files)
    files.update(zip_entries)
    with zipfile.ZipFile(os.path.join(OUT, case, 'Cuven.ipa'), 'w', zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(files):
            archive.writestr(name, files[name])


def main():
    with open(os.path.join(FIXTURES, 'good.json'), encoding='utf-8') as f:
        good = json.load(f)
    for key in ('app', 'extension'):
        good[key]['manifest'] = load_manifest(good[key]['manifest'])
    with open(os.path.join(FIXTURES, 'cases.json'), encoding='utf-8') as f:
        cases = json.load(f)
    rows = [('good', '')]
    build('good', good, [])
    names = set()
    for c in cases:
        if c['name'] in names or not c.get('expect'):
            raise SystemExit('case %r: duplicate name or no expected text' % c['name'])
        names.add(c['name'])
        build(c['name'], good, c['ops'])
        rows.append((c['name'], c['expect']))
    with open(os.path.join(OUT, 'cases.tsv'), 'w', encoding='utf-8') as f:
        for name, expect in rows:
            f.write('%s\t%s\n' % (name, expect))


main()
