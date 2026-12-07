#!/usr/bin/env bash
# The privacy gate (DESIGN13 H10): checks a built Cuven IPA, and the Swift sources it was built from, against what
# the app promises about privacy. It fails on the first regression instead of trusting review.
#
# Usage: scripts/privacy-gate.sh [--source DIR] <Cuven-unsigned.ipa | Payload directory | Cuven.app>
#
# On the bundle (the app and its packet tunnel extension):
#   layout          one app, exactly the allowed app extensions, no embedded frameworks, dylibs or bundles
#   info-plist      Info.plist keys within an allowlist per bundle (any new usage description, background mode,
#                   URL scheme or other capability fails), the extension a packet tunnel
#   manifest        PrivacyInfo.xcprivacy in both bundles: no tracking, no tracking domains, no collected data,
#                   only approved reasons
#   required-reason the required-reason API categories the executable uses, derived from its imported symbols and
#                   Objective-C selectors, equal the categories its manifest declares (a missing or a stale entry
#                   fails)
#   log-symbols     no Swift print, debugPrint, dump, os_signpost or os.Logger and no syslog, ASL or printf family
#                   in either executable; any other logging symbol, the Swift os_log functions included, must be on
#                   the allowlist (gomobile's and cgo's glue, the os_log calls SwiftUI inlines)
# On the sources (ios/App, ios/Shared, ios/Tunnel; tests are not shipped):
#   src-logging     no print, debugPrint, dump, NSLog, os_log, Logger, OSLog or stdout/stderr writes, also when
#                   written with their module (Swift.print, Foundation.NSLog, os.os_log)
#   src-urlsession  URLSession only in the speed test (ios/App/SpeedTest) and the module updater's services
#   src-pasteboard  pasteboard writes only through setItems with .localOnly and .expirationDate; text selection
#                   only on the allowlisted pages (D13-H4)
#   src-defaults    every UserDefaults key the code uses is listed in ios/Shared/StorageManifest.swift; no shared
#                   UserDefaults suite, no write without a key the gate can read, and UserDefaults is only ever
#                   held as `defaults` (so every call is seen) (D13-H12)
#   src-protection  every file the code writes or creates uses complete data protection in that call's own
#                   arguments; writes whose protection the gate cannot see (FileHandle, OutputStream, copying,
#                   moving or linking items) fail (D13-H12)
#
# A failure prints "privacy-gate: FAIL <check>: <detail>" and the script exits 1. The allowlists below are part of
# the promise: widening one is a deliberate change to this file, reviewed like any other. Needs python3 only (no
# Xcode tools), so it runs on macOS CI after packaging and on Linux; scripts/privacy-gate-fixtures/run.sh checks
# that it fails on each must-fail fixture.
set -euo pipefail

usage() {
    echo "usage: $0 [--source DIR] <Cuven-unsigned.ipa | Payload directory | Cuven.app>" >&2
    exit 2
}

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source_dir="$(cd "$here/.." && pwd)"
target=""
while [ $# -gt 0 ]; do
    case "$1" in
    --source)
        [ $# -ge 2 ] || usage
        source_dir="$2"
        shift 2
        ;;
    -h | --help) usage ;;
    -*) usage ;;
    *)
        [ -z "$target" ] || usage
        target="$1"
        shift
        ;;
    esac
done
[ -n "$target" ] || usage
[ -e "$target" ] || { echo "privacy-gate: $target does not exist" >&2; exit 2; }
[ -d "$source_dir/ios" ] || { echo "privacy-gate: $source_dir has no ios directory" >&2; exit 2; }
command -v python3 >/dev/null || { echo "privacy-gate: python3 is required" >&2; exit 2; }

exec python3 -I - "$source_dir" "$target" <<'PY'
import os
import plistlib
import re
import shutil
import struct
import sys
import tempfile
import zipfile

SOURCE, TARGET = sys.argv[1], sys.argv[2]
failures = []


def ok(check, detail=''):
    print('privacy-gate: ok   %s%s' % (check, (': ' + detail) if detail else ''))


def fail(check, detail):
    failures.append(check)
    print('privacy-gate: FAIL %s: %s' % (check, detail))


# ---------------------------------------------------------------------------------------------------------------
# Allowlists and tables. Widening any of them widens what the app may do.

EXTENSIONS = {'CuvenTunnel.appex'}  # the only app extension: the packet tunnel
FRAMEWORKS = set()  # embedded frameworks: none, the Go cores are linked statically

INFO_COMMON = {
    'BuildMachineOSBuild', 'CFBundleDevelopmentRegion', 'CFBundleDisplayName', 'CFBundleExecutable',
    'CFBundleIdentifier', 'CFBundleInfoDictionaryVersion', 'CFBundleName', 'CFBundlePackageType',
    'CFBundleShortVersionString', 'CFBundleSupportedPlatforms', 'CFBundleVersion', 'LSRequiresIPhoneOS',
    'MinimumOSVersion', 'UIDeviceFamily', 'UIRequiredDeviceCapabilities',
    'CuvenCommit',  # the commit the build is made from (诊断 shows it); its value is checked below
}
INFO_KEYS = {
    'app': INFO_COMMON | {
        'CFBundleIcons', 'CFBundleIcons~ipad', 'UILaunchScreen', 'UISupportedInterfaceOrientations',
        'UISupportedInterfaceOrientations~ipad',
        'NSCameraUsageDescription',  # the QR scanner; images are recognised on the device
        'NSLocalNetworkUsageDescription',  # device enrollment with a relay on the LAN
    },
    'extension': INFO_COMMON | {'NSExtension'},
}
INFO_BUILD_KEY = re.compile(r'^DT[A-Za-z]+$')  # build metadata Xcode adds (DTSDKName, DTXcode, ...)
COMMIT = re.compile(r'^([0-9a-f]{40}|unknown)$')  # CuvenCommit: a full commit, or a local build's "unknown"

MANIFEST_KEYS = {'NSPrivacyTracking', 'NSPrivacyTrackingDomains', 'NSPrivacyCollectedDataTypes',
                 'NSPrivacyAccessedAPITypes'}

# Required-reason API categories: how an executable reveals that it uses one, and the reasons we may declare.
# Imported symbols cover the C functions, Foundation constants and Swift overlay accessors; selectors cover the
# Objective-C properties (ProcessInfo.systemUptime, UITextInputMode.activeInputModes).
CATEGORIES = {
    'NSPrivacyAccessedAPICategoryFileTimestamp': {
        'symbols': re.compile(
            r'^_(stat|fstat|lstat|fstatat|getattrlist|getattrlistbulk|fgetattrlist|getattrlistat)(64)?(\$INODE64)?$'
            r'|^_NSFile(Creation|Modification)Date$|^_NSURL(ContentModification|Creation)DateKey$'
            r'|URLResourceValuesV\d+(contentModificationDate|creationDate)'),
        'selectors': {'fileModificationDate', 'fileCreationDate'},
        # C617.1: metadata of files inside the app's own container (the Go runtime's stat family).
        'reasons': {'C617.1'},
    },
    'NSPrivacyAccessedAPICategorySystemBootTime': {
        'symbols': re.compile(r'^_mach_absolute_time$'),
        'selectors': {'systemUptime'},
        # 35F9.1: elapsed time between events in the app (timers, the speed test); never sent off the device.
        'reasons': {'35F9.1'},
    },
    'NSPrivacyAccessedAPICategoryUserDefaults': {
        'symbols': re.compile(r'NSUserDefaults|7SwiftUI10AppStorageV'),
        'selectors': set(),
        # CA92.1: defaults only this app (or this extension) reads and writes.
        'reasons': {'CA92.1'},
    },
    'NSPrivacyAccessedAPICategoryDiskSpace': {
        'symbols': re.compile(
            r'^_(statfs|fstatfs|statvfs|fstatvfs)(64)?(\$INODE64)?$|^_NSFileSystem(Free)?Size$'
            r'|^_NSURLVolume(AvailableCapacity|AvailableCapacityForImportantUsage|AvailableCapacityForOpportunisticUsage'
            r'|TotalCapacity)Key$|URLResourceValuesV\d+volume(AvailableCapacity|TotalCapacity)'),
        'selectors': set(),
        'reasons': {'E174.1'},  # checking for space before writing, if it is ever needed
    },
    'NSPrivacyAccessedAPICategoryActiveKeyboards': {
        'symbols': re.compile(r'(?!)'),
        'selectors': {'activeInputModes'},
        'reasons': set(),  # never: third-party keyboards are refused, not inspected (D13-H5)
    },
}

# Logging in the executables. FORBIDDEN never; any other LOGGING symbol must match LOGGING_ALLOWED.
FORBIDDEN_SYMBOLS = re.compile(
    r'\$ss5print_|\$ss10debugPrint_|\$ss4dump_|2os6LoggerV|os_signpost'
    r'|\$s2os0A9_signpost'  # the Swift os overlay's os_signpost (its mangled name does not spell os_signpost)
    r'|^_(NSLogv|syslog|vsyslog|openlog|printf|vprintf|puts|putchar|perror)$|^_asl_')
# The Swift os overlay's os_log functions are mangled without the text "os_log" (_$s2os0A4_log_...), so they are
# named here explicitly.
LOGGING_SYMBOLS = re.compile(r'NSLog|os_log|OSLog|\$s2os0A4_log|^___std(err|out)p$'
                             r'|^_(fprintf|vfprintf|fputs|fputc|fwrite|dprintf)$')
LOGGING_ALLOWED = re.compile(
    r'^_NSLog$'  # gomobile's Objective-C glue (fatal errors only)
    r'|^__os_log_impl$|^_os_log_create$|^_os_log_type_enabled$|^__os_log_default$'  # gomobile's stdout/stderr bridge
    r'|^_fprintf$|^___stderrp$'  # the cgo runtime's fatal messages
    r'|^__swift_FORCE_LOAD_\$_swiftOSLog$|^_\$sSo13os_log_type_ta0A0E|7SwiftUI3LogO'  # SwiftUI inlines
    # SwiftUI's inlined Log.runtimeIssues calls exactly this overload, os_log(_: OSLogType, dso:, log:, _:
    # StaticString, _: CVarArg...); every app build imports it (CI IPAs 1f321c7, 682b10a, 71d2e77). An app's own
    # os_log("...") call is the message-first overload, a different symbol, and fails.
    r'|^_\$s2os0A4_log_3dso0B0__ySo0a1_B7_type_ta_SVSo03OS_a1_B0Cs12StaticStringVs7CVarArg_pdtF$'
)

SOURCE_ROOTS = ('ios/App', 'ios/Shared', 'ios/Tunnel')
URLSESSION_FILES = re.compile(r'^ios/App/SpeedTest/[^/]+\.swift$|^ios/App/Modules/ModuleServices\.swift$')
TEXT_SELECTION_FILES = {
    'ios/App/Screens/Settings/LicensesView.swift',  # licence texts
    'ios/App/Screens/Settings/SettingsView.swift',  # the version number
}
STORAGE_MANIFEST = 'ios/Shared/StorageManifest.swift'

# ---------------------------------------------------------------------------------------------------------------
# Mach-O: imported symbols (LC_SYMTAB undefined externals and LC_DYLD_CHAINED_FIXUPS imports) and the strings of
# __objc_methname, for thin and universal 64-bit files.

LC_SEGMENT_64, LC_SYMTAB, LC_DYLD_CHAINED_FIXUPS = 0x19, 0x2, 0x80000034


def macho_slices(data):
    magic = struct.unpack_from('>I', data, 0)[0]
    if magic in (0xcafebabe, 0xcafebabf):
        count = struct.unpack_from('>I', data, 4)[0]
        out = []
        for i in range(count):
            if magic == 0xcafebabf:
                _, _, off, size, _, _ = struct.unpack_from('>iiQQII', data, 8 + i * 32)
            else:
                _, _, off, size, _ = struct.unpack_from('>iiIII', data, 8 + i * 20)
            out.append(data[off:off + size])
        return out
    return [data]


def cstring(blob, start):
    end = blob.index(b'\0', start)
    return blob[start:end].decode('utf-8', 'replace')


def macho_imports(path):
    data = open(path, 'rb').read()
    imports, selectors = set(), set()
    for blob in macho_slices(data):
        if len(blob) < 32 or struct.unpack_from('<I', blob, 0)[0] != 0xfeedfacf:
            raise ValueError('%s is not a 64-bit Mach-O file' % path)
        ncmds, sizeofcmds = struct.unpack_from('<II', blob, 16)
        off, end = 32, 32 + sizeofcmds
        if end > len(blob) or ncmds > sizeofcmds // 8:
            raise ValueError('%s: load commands do not fit the file' % path)
        for _ in range(ncmds):
            cmd, size = struct.unpack_from('<II', blob, off)
            if size < 8 or off + size > end:
                raise ValueError('%s: malformed load command at %d' % (path, off))
            if cmd == LC_SEGMENT_64:
                nsects = struct.unpack_from('<I', blob, off + 64)[0]
                for s in range(nsects):
                    base = off + 72 + s * 80
                    name = blob[base:base + 16].rstrip(b'\0').decode()
                    _, ssize, soff = struct.unpack_from('<QQI', blob, base + 32)
                    if name == '__objc_methname' and soff:
                        for sel in blob[soff:soff + ssize].split(b'\0'):
                            if sel:
                                selectors.add(sel.decode('utf-8', 'replace'))
            elif cmd == LC_SYMTAB:
                symoff, nsyms, stroff, _ = struct.unpack_from('<IIII', blob, off + 8)
                for i in range(nsyms):
                    strx, ntype = struct.unpack_from('<IB', blob, symoff + i * 16)
                    if not ntype & 0xe0 and ntype & 0x0e == 0 and ntype & 0x01:
                        imports.add(cstring(blob, stroff + strx))
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                dataoff, datasize = struct.unpack_from('<II', blob, off + 8)
                h = blob[dataoff:dataoff + datasize]
                _, _, imports_offset, symbols_offset, count, fmt, _ = struct.unpack_from('<7I', h, 0)
                for i in range(count):
                    if fmt == 1:
                        name_off = struct.unpack_from('<I', h, imports_offset + i * 4)[0] >> 9
                    elif fmt == 2:
                        name_off = struct.unpack_from('<I', h, imports_offset + i * 8)[0] >> 9
                    elif fmt == 3:
                        name_off = struct.unpack_from('<Q', h, imports_offset + i * 16)[0] >> 32
                    else:
                        raise ValueError('%s: unknown chained import format %d' % (path, fmt))
                    imports.add(cstring(h, symbols_offset + name_off))
            off += size
    return imports, selectors


# ---------------------------------------------------------------------------------------------------------------
# The bundle.

def open_target(target, scratch):
    """Returns the .app directory of target (an .ipa, a Payload directory or an .app)."""
    if os.path.isfile(target):
        with zipfile.ZipFile(target) as archive:
            for name in archive.namelist():
                parts = name.replace('\\', '/').split('/')
                if name.startswith('/') or '..' in parts:
                    raise ValueError('unsafe path in the archive: %r' % name)
            archive.extractall(scratch)
        target = os.path.join(scratch, 'Payload')
    if target.rstrip('/').endswith('.app'):
        return target
    apps = sorted(d for d in os.listdir(target) if d.endswith('.app'))
    if len(apps) != 1:
        raise ValueError('expected one .app in %s, found %s' % (target, apps or 'none'))
    return os.path.join(target, apps[0])


def load_plist(path):
    with open(path, 'rb') as f:
        return plistlib.load(f)


def check_layout(app):
    problems = []
    plugins = os.path.join(app, 'PlugIns')
    found = set(os.listdir(plugins)) if os.path.isdir(plugins) else set()
    if found != EXTENSIONS:
        problems.append('app extensions %s, expected %s' % (sorted(found), sorted(EXTENSIONS)))
    for root, dirs, files in os.walk(app):
        rel = os.path.relpath(root, app)
        if os.path.basename(root) == 'Frameworks':
            extra = set(dirs) | set(files)
            if extra - FRAMEWORKS:
                problems.append('%s embeds %s' % (rel, sorted(extra - FRAMEWORKS)))
        for name in dirs:
            if name.endswith(('.framework', '.bundle')) and name not in FRAMEWORKS:
                problems.append('%s/%s' % (rel, name))
        for name in files:
            if name.endswith('.dylib'):
                problems.append('%s/%s' % (rel, name))
    if problems:
        fail('layout', '; '.join(sorted(set(problems))))
    else:
        ok('layout', 'one app, %s, no embedded frameworks or dylibs' % ', '.join(sorted(EXTENSIONS)))


def check_bundle(kind, bundle):
    label = 'app' if kind == 'app' else os.path.basename(bundle)
    info_path = os.path.join(bundle, 'Info.plist')
    if not os.path.isfile(info_path):
        fail('info-plist', '%s has no Info.plist' % label)
        return
    info = load_plist(info_path)
    extra = sorted(k for k in info if k not in INFO_KEYS[kind] and not INFO_BUILD_KEY.match(k))
    commit = info.get('CuvenCommit')
    if extra:
        fail('info-plist', '%s declares keys outside the allowlist: %s' % (label, ', '.join(extra)))
    elif commit is not None and not (isinstance(commit, str) and COMMIT.match(commit)):
        fail('info-plist', '%s: CuvenCommit is neither a 40-digit commit nor "unknown"' % label)
    elif kind == 'extension' and (info.get('NSExtension') or {}).get('NSExtensionPointIdentifier') != \
            'com.apple.networkextension.packet-tunnel':
        fail('info-plist', '%s is not a packet tunnel provider' % label)
    else:
        ok('info-plist', '%s: %d keys, all allowed' % (label, len(info)))

    executable = os.path.join(bundle, info.get('CFBundleExecutable', ''))
    if not info.get('CFBundleExecutable') or not os.path.isfile(executable):
        fail('required-reason', '%s: no executable' % label)
        return
    try:
        imports, selectors = macho_imports(executable)
    except (ValueError, IndexError, struct.error) as e:
        fail('required-reason', '%s: cannot read the executable: %s' % (label, e))
        return

    used = {}
    for category, spec in CATEGORIES.items():
        evidence = sorted(s for s in imports if spec['symbols'].search(s)) + sorted(selectors & spec['selectors'])
        if evidence:
            used[category] = evidence

    manifest_path = os.path.join(bundle, 'PrivacyInfo.xcprivacy')
    if not os.path.isfile(manifest_path):
        fail('manifest', '%s has no PrivacyInfo.xcprivacy; its executable uses %s' % (
            label, ', '.join(sorted(used)) or 'no required-reason API'))
        declared = None
    else:
        declared = check_manifest(label, load_plist(manifest_path))
    if declared is not None:
        missing = sorted(set(used) - set(declared))
        stale = sorted(set(declared) - set(used))
        problems = ['uses %s (%s) but does not declare it' % (c, ', '.join(used[c][:4])) for c in missing]
        problems += ['declares %s, which the executable does not use' % c for c in stale]
        if problems:
            fail('required-reason', '%s %s' % (label, '; '.join(problems)))
        else:
            ok('required-reason', '%s: %s' % (label, ', '.join(
                '%s %s' % (c.replace('NSPrivacyAccessedAPICategory', ''), '/'.join(declared[c])) for c in sorted(used))
                or 'none'))

    forbidden = sorted(s for s in imports if FORBIDDEN_SYMBOLS.search(s))
    unknown = sorted(s for s in imports if LOGGING_SYMBOLS.search(s) and not LOGGING_ALLOWED.search(s)
                     and s not in forbidden)
    if forbidden or unknown:
        fail('log-symbols', '%s imports %s' % (label, ', '.join(forbidden + unknown)))
    else:
        ok('log-symbols', '%s: no logging beyond the gomobile, cgo and SwiftUI glue' % label)


def check_manifest(label, manifest):
    """Checks the fixed statements and returns {category: reasons}, or None when the manifest is malformed."""
    problems = []
    if not isinstance(manifest, dict):
        fail('manifest', '%s: not a dictionary' % label)
        return None
    keys = set(manifest)
    if keys != MANIFEST_KEYS:
        problems.append('keys %s, expected %s' % (sorted(keys), sorted(MANIFEST_KEYS)))
    if manifest.get('NSPrivacyTracking') is not False:
        problems.append('NSPrivacyTracking must be false')
    if manifest.get('NSPrivacyTrackingDomains') != []:
        problems.append('NSPrivacyTrackingDomains must be empty')
    if manifest.get('NSPrivacyCollectedDataTypes') != []:
        problems.append('NSPrivacyCollectedDataTypes must be empty: the app collects no data')
    declared = {}
    entries = manifest.get('NSPrivacyAccessedAPITypes')
    if not isinstance(entries, list):
        problems.append('NSPrivacyAccessedAPITypes must be an array')
        entries = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {'NSPrivacyAccessedAPIType', 'NSPrivacyAccessedAPITypeReasons'}:
            problems.append('malformed entry %r' % (entry,))
            continue
        category, reasons = entry['NSPrivacyAccessedAPIType'], entry['NSPrivacyAccessedAPITypeReasons']
        if category not in CATEGORIES:
            problems.append('unknown category %s' % category)
            continue
        if category in declared:
            problems.append('%s declared twice' % category)
        if not isinstance(reasons, list) or not reasons or not set(reasons) <= CATEGORIES[category]['reasons'] \
                or len(set(reasons)) != len(reasons):
            problems.append('%s reasons %s, approved %s' % (category, reasons, sorted(CATEGORIES[category]['reasons'])))
        declared[category] = reasons if isinstance(reasons, list) else []
    if problems:
        fail('manifest', '%s: %s' % (label, '; '.join(problems)))
        return None
    ok('manifest', '%s: no tracking, no collected data, %d declared categories' % (label, len(declared)))
    return declared


# ---------------------------------------------------------------------------------------------------------------
# Swift sources. strip() blanks comments and string literal contents, keeping offsets and newlines, and returns
# the literals by offset.

def strip(text):
    out = list(text)
    literals = {}
    n = len(text)

    def blank(a, b):
        for k in range(a, b):
            if out[k] != '\n':
                out[k] = ' '

    def string_end(i):
        """i at the opening quote(s), possibly after '#'s; returns the offset after the literal."""
        hashes = 0
        while text[i] == '#':
            hashes += 1
            i += 1
        multi = text.startswith('"""', i)
        quote = '"""' if multi else '"'
        j = i + len(quote)
        close = quote + '#' * hashes
        escape = '\\' + '#' * hashes
        while j < n:
            if text.startswith(escape + '(', j):
                depth, j = 1, j + len(escape) + 1
                while j < n and depth:
                    c = text[j]
                    if c == '"' or (c == '#' and text.startswith('"', j + 1)):
                        j = string_end(j)
                        continue
                    depth += c == '('
                    depth -= c == ')'
                    j += 1
                continue
            if text.startswith(escape, j):
                j += len(escape) + 1
                continue
            if text.startswith(close, j):
                return j + len(close)
            if not multi and text[j] == '\n':
                return j  # unterminated; stop at the line end
            j += 1
        return n

    i = 0
    while i < n:
        if text.startswith('//', i):
            j = text.find('\n', i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif text.startswith('/*', i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith('/*', j):
                    depth, j = depth + 1, j + 2
                elif text.startswith('*/', j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif text[i] == '"' or (text[i] == '#' and re.match(r'#+"', text[i:i + 8])):
            j = string_end(i)
            start = text.index('"', i)
            body_start = start + (3 if text.startswith('"""', start) else 1)
            literal = text[body_start:j].rstrip('#')
            literal = literal[:-3] if literal.endswith('"""') else literal[:-1] if literal.endswith('"') else literal
            literals[i] = literal
            blank(body_start, max(body_start, j - 1))
            i = j
        else:
            i += 1
    return ''.join(out), literals


def balanced(code, open_at):
    """code[open_at] is '('; returns the text up to its matching ')'."""
    depth = 0
    for k in range(open_at, len(code)):
        depth += code[k] == '('
        depth -= code[k] == ')'
        if depth == 0:
            return code[open_at + 1:k]
    return code[open_at + 1:]


def line_of(text, offset):
    return text.count('\n', 0, offset) + 1


class SourceFile:
    def __init__(self, root, rel):
        self.rel = rel
        with open(os.path.join(root, rel), encoding='utf-8') as f:
            self.text = f.read()
        self.code, self.literals = strip(self.text)

    def where(self, offset):
        return '%s:%d' % (self.rel, line_of(self.text, offset))


def source_files(root):
    files = []
    for top in SOURCE_ROOTS:
        for dirpath, _, names in os.walk(os.path.join(root, top)):
            for name in sorted(names):
                if name.endswith('.swift'):
                    files.append(SourceFile(root, os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, '/')))
    return sorted(files, key=lambda f: f.rel)


# A call by its bare name or qualified with its module (Swift.print, Foundation.NSLog, os.os_log), never a method
# of some other value (self.dump(...)).
MODULE_QUALIFIER = r'(?<![\w.])(?:(?:Swift|Foundation|Darwin|Glibc|os|OSLog)\s*\.\s*)?'
LOG_CALL = re.compile(MODULE_QUALIFIER + r'(print|debugPrint|dump|NSLog|NSLogv|os_log|os_signpost|fputs|fprintf|printf|'
                      r'puts|putchar|perror)\s*\(')
LOG_OTHER = re.compile(MODULE_QUALIFIER + r'Logger\s*\(|\bOSLog\b|\bFileHandle\s*\.\s*standard(Error|Output)\b'
                       r'|^\s*import\s+(OSLog|os\.log)\b', re.M)


def check_source_logging(files):
    found = []
    for f in files:
        for m in list(LOG_CALL.finditer(f.code)) + list(LOG_OTHER.finditer(f.code)):
            found.append('%s %s' % (f.where(m.start()), m.group(0).strip()))
    if found:
        fail('src-logging', '; '.join(found))
    else:
        ok('src-logging', '%d Swift files write no log' % len(files))


def check_source_urlsession(files):
    found = [f.where(m.start()) for f in files if not URLSESSION_FILES.match(f.rel)
             for m in re.finditer(r'\bURLSession\b', f.code)]
    if found:
        fail('src-urlsession', 'URLSession outside the speed test and the module updater: %s' % ', '.join(found))
    else:
        ok('src-urlsession', 'URLSession only in the speed test and the module updater')


PASTEBOARD_ASSIGN = re.compile(r'UIPasteboard[\w.\s]*?\.(string|strings|url|urls|image|images|color|colors|items)\s*=(?!=)')
PASTEBOARD_CALL = re.compile(r'UIPasteboard[\w.\s]*?\.(addItems|setValue|setData|setObjects|setItems)\s*\(')
PASTEBOARD_ALIAS = re.compile(r'\b(let|var)\s+\w+\s*(:\s*UIPasteboard\s*)?=\s*UIPasteboard\b')


def check_source_pasteboard(files):
    found = []
    for f in files:
        for m in PASTEBOARD_ASSIGN.finditer(f.code):
            found.append('%s sets .%s, which reaches Universal Clipboard' % (f.where(m.start()), m.group(1)))
        for m in PASTEBOARD_ALIAS.finditer(f.code):
            found.append('%s keeps the pasteboard in a variable; write it in one setItems call' % f.where(m.start()))
        for m in PASTEBOARD_CALL.finditer(f.code):
            if m.group(1) != 'setItems':
                found.append('%s calls %s' % (f.where(m.start()), m.group(1)))
                continue
            args = balanced(f.code, m.end() - 1)
            if not re.search(r'\.localOnly\s*:\s*true', args) or '.expirationDate' not in args:
                found.append('%s setItems without .localOnly: true and .expirationDate' % f.where(m.start()))
        if f.rel not in TEXT_SELECTION_FILES:
            for m in re.finditer(r'\.textSelection\s*\(\s*\.enabled', f.code):
                found.append('%s text selection (the system Copy reaches Universal Clipboard)' % f.where(m.start()))
    if found:
        fail('src-pasteboard', '; '.join(found))
    else:
        ok('src-pasteboard', 'pasteboard writes are local and expire')


DEFAULTS_RECEIVER = r'(?:\bdefaults|\bUserDefaults\s*\.\s*standard)\s*\.\s*'
DEFAULTS_CALL = re.compile(DEFAULTS_RECEIVER + r'(set|setValue|bool|string|integer|double|float|data|object|array|'
                           r'dictionary|stringArray|url|removeObject|value)\s*\(')
# Writes that carry no single key the gate could check against the manifest.
DEFAULTS_UNKEYED = re.compile(DEFAULTS_RECEIVER + r'(setValuesForKeys|setPersistentDomain)\s*\(')
# UserDefaults is held only as `defaults` (a property, parameter or local), so DEFAULTS_CALL sees every use; any
# other name, by type or by assignment, fails (as PASTEBOARD_ALIAS does for the pasteboard).
DEFAULTS_TYPED = re.compile(r'(?<![\w.])(\w+)\s*:\s*UserDefaults\b')
DEFAULTS_ASSIGNED = re.compile(r'\b(?:let|var)\s+(\w+)\s*(?::[^=\n]*)?=\s*'
                               r'(?:UserDefaults\s*\.\s*standard|(?:self\s*\.\s*)?defaults)\s*(?=[;\n)}]|$)', re.M)
APP_STORAGE = re.compile(r'@AppStorage\s*\(')
TYPE_DECL = r'\b(?:enum|struct|class|actor|extension)\s+%s\b'
CONSTANT = r'\b(?:static\s+)?let\s+%s\s*(?::\s*String\s*)?=\s*(?=["#])'


def check_source_defaults(root, files):
    manifest = next((f for f in files if f.rel == STORAGE_MANIFEST), None)
    if manifest is None:
        fail('src-defaults', '%s is missing (D13-H12): there is no list to check the UserDefaults keys against'
             % STORAGE_MANIFEST)
        return
    listed = set(manifest.literals.values())

    def constants(f, name):
        """(offset, value) of every string constant called name in f."""
        return [(m.end(), f.literals[m.end()]) for m in re.finditer(CONSTANT % re.escape(name), f.code)
                if m.end() in f.literals]

    def resolve(f, at, expr):
        """The string values expr may name at offset at of f; several when it cannot tell which."""
        parts = [p for p in re.split(r'\s*\.\s*', expr.strip()) if p]
        if not parts:
            return []
        name, owner = parts[-1], parts[-2] if len(parts) > 1 else None
        if owner in (None, 'Self', 'self'):
            # The nearest declaration above the use: the constant of the type being written.
            local = constants(f, name)
            above = [c for c in local if c[0] < at]
            values = [max(above)[1]] if above else [v for _, v in local]
        else:
            scope = [g for g in files if re.search(TYPE_DECL % re.escape(owner), g.code)]
            values = [v for g in scope for _, v in constants(g, name)]
        return values or [v for g in files for _, v in constants(g, name)]

    problems, keys = [], set()
    for f in files:
        if f is manifest:
            continue
        for m in re.finditer(r'UserDefaults\s*\(\s*suiteName', f.code):
            problems.append('%s opens a shared UserDefaults suite' % f.where(m.start()))
        for m in DEFAULTS_UNKEYED.finditer(f.code):
            problems.append('%s calls %s, whose keys the gate cannot check; set each key with set(_:forKey:)'
                            % (f.where(m.start()), m.group(1)))
        for m in list(DEFAULTS_TYPED.finditer(f.code)) + list(DEFAULTS_ASSIGNED.finditer(f.code)):
            if m.group(1) != 'defaults':
                problems.append('%s keeps UserDefaults in `%s`; name it `defaults` so the gate sees its keys'
                                % (f.where(m.start(1)), m.group(1)))
        sites = []
        for m in DEFAULTS_CALL.finditer(f.code):
            open_at = m.end() - 1
            args = balanced(f.code, open_at)
            k = re.search(r'forKey\s*:\s*', args)
            if k:
                sites.append(open_at + 1 + k.end())
            else:
                problems.append('%s: %s without forKey:, so the gate cannot check its key'
                                % (f.where(m.start()), m.group(1)))
        for m in APP_STORAGE.finditer(f.code):
            sites.append(m.end() + len(f.code[m.end():]) - len(f.code[m.end():].lstrip()))
        for at in sites:
            if at in f.literals:
                values = [f.literals[at]]
            else:
                expr = re.match(r'[\w.\s]*\w', f.code[at:])
                values = resolve(f, at, expr.group(0)) if expr else []
                if not values:
                    problems.append('%s: cannot resolve the UserDefaults key %r to a string constant'
                                    % (f.where(at), f.code[at:at + 40].split(')')[0].strip()))
                    continue
            for v in values:
                keys.add(v)
                if v not in listed:
                    problems.append('%s: UserDefaults key "%s" is not in %s' % (f.where(at), v, STORAGE_MANIFEST))
    if problems:
        fail('src-defaults', '; '.join(sorted(set(problems))))
    else:
        ok('src-defaults', '%d UserDefaults keys, all in the storage manifest' % len(keys))


COMPLETE = re.compile(r'protectionKey\s*:\s*(?:FileProtectionType)?\s*\.\s*complete\b(?!Un)'
                      r'|\.completeFileProtection\b(?!Un)|fileProtection\s*=\s*(?:FileProtectionType)?\s*\.\s*complete\b(?!Un)')


# Writes whose data protection the gate cannot see in the call: a new file from a handle or a stream, or an item
# copied, moved or linked (it keeps its source's class), through FileManager or the POSIX calls (rename, link,
# symlink and their *at/_np forms, called by their bare or module-qualified name with an unlabelled first argument,
# so a Swift method such as link(encrypted:) is not one). One that is needed is reviewed and then excluded in
# REVIEWED_WRITES on purpose.
UNCHECKED_WRITE = re.compile(r'\bFileHandle\s*\(\s*for(?:Writing|Updating)|\bOutputStream\s*\('
                             r'|\.\s*(?:copyItem|moveItem|replaceItem|replaceItemAt|linkItem|createSymbolicLink)\s*\('
                             r'|(?<![\w.])(?<!func )(?:(?:Darwin|Glibc|Foundation)\s*\.\s*)?'
                             r'(?:rename|renameat|renamex_np|renameatx_np|link|linkat|symlink|symlinkat)\s*\((?!\s*\w+\s*:)')

# Reviewed exceptions to UNCHECKED_WRITE: (file, call) -> why the moved or linked file is protected anyway.
REVIEWED_WRITES = {
    ('ios/App/Experimental/ComparisonFileStore.swift', 'rename'):
        'Comparison.json is written to a declared .tmp with .completeFileProtection and backup exclusion first; '
        'rename(2) keeps both attributes with the file (reviewed 2026-12-03, app 0133fd9)',
}


def check_source_protection(files):
    found = []
    for f in files:
        for m in re.finditer(r'\.write\s*\(\s*to(?:File)?\s*:', f.code):
            if not re.search(r'\.completeFileProtection\b(?!Un)', balanced(f.code, f.code.index('(', m.start()))):
                found.append('%s writes a file without .completeFileProtection' % f.where(m.start()))
        # Each call carries its own protection: another call in the same file says nothing about this one.
        for m in re.finditer(r'\b(createFile|createDirectory)\s*\(', f.code):
            if not COMPLETE.search(balanced(f.code, m.end() - 1)):
                found.append('%s %s without complete protection' % (f.where(m.start()), m.group(1)))
        for m in UNCHECKED_WRITE.finditer(f.code):
            what = re.sub(r'\s+', '', m.group(0)).lstrip('.').rstrip('(').split('.')[-1]
            if (f.rel, what) in REVIEWED_WRITES:
                continue
            found.append('%s %s writes a file whose protection the gate cannot check' % (f.where(m.start()), what))
    if found:
        fail('src-protection', '; '.join(found))
    else:
        ok('src-protection', 'every written file has complete protection')


def main():
    scratch = tempfile.mkdtemp(prefix='privacy-gate-')
    try:
        try:
            app = open_target(TARGET, scratch)
        except (ValueError, zipfile.BadZipFile, OSError) as e:
            fail('layout', str(e))
            return
        check_layout(app)
        check_bundle('app', app)
        for name in sorted(EXTENSIONS):
            if os.path.isdir(os.path.join(app, 'PlugIns', name)):
                check_bundle('extension', os.path.join(app, 'PlugIns', name))
        files = source_files(SOURCE)
        if not files:
            fail('src-logging', 'no Swift sources under %s' % SOURCE)
            return
        check_source_logging(files)
        check_source_urlsession(files)
        check_source_pasteboard(files)
        check_source_defaults(SOURCE, files)
        check_source_protection(files)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


main()
if failures:
    print('privacy-gate: %d check(s) failed: %s' % (len(failures), ', '.join(sorted(set(failures)))))
    sys.exit(1)
print('privacy-gate: all checks passed')
PY
