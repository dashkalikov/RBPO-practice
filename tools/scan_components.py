import argparse
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
from subprocess import check_output


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = (
    ('Qt Base', 'qt6-base', 'Qt6Core.dll', 'direct', ['3FA.exe']),
    ('OpenCV', 'opencv', 'libopencv_core-412.dll', 'direct', ['3FA.exe']),
    ('OpenSSL', 'openssl', 'libcrypto-3-x64.dll', 'direct', ['3FA.exe']),
    ('SQLite', 'sqlite3', 'libsqlite3-0.dll', 'transitive', ['sqldrivers/qsqlite.dll']),
    ('zlib', 'zlib', 'zlib1.dll', 'transitive', ['Qt6Core.dll', 'libopencv_core-412.dll']),
)
DEPENDENCIES = {
    '3FA': ['Qt Base', 'OpenCV', 'OpenSSL', 'NTL'],
    'Qt Base': ['SQLite', 'zlib'],
    'OpenCV': ['zlib'],
    'OpenSSL': [],
    'SQLite': [],
    'zlib': [],
    'NTL': [],
}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def imports(path):
    output = check_output(['objdump.exe', '-p', path], text=True, encoding='utf-8', errors='replace')
    return re.findall(r'DLL Name:\s+([^\s]+)', output)


def write(directory, name, data):
    (directory / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description='Inventory dependencies of the saved 3FA Windows build.')
    parser.add_argument('--build-dir', type=Path, required=True)
    parser.add_argument('--ntl-dir', type=Path, required=True)
    parser.add_argument('--sdk', type=Path, default=Path('C:/msys64/ucrt64'))
    parser.add_argument('--output', type=Path, default=ROOT / 'build/sca')
    args = parser.parse_args()
    release = args.build_dir.resolve()
    package_db = args.sdk.parent / 'var/lib/pacman/local'
    args.output.mkdir(parents=True, exist_ok=True)

    targets = ('3FA.exe', 'Qt6Core.dll', 'libopencv_core-412.dll', 'sqldrivers/qsqlite.dll')
    observed_imports = {name: imports(release / name) for name in targets}
    components = []
    for name, package, dll, relation, importers in PACKAGES:
        descriptor, = package_db.glob(f'mingw-w64-ucrt-x86_64-{package}-[0-9]*/desc')
        metadata = {fields[0]: fields[1:] for raw in descriptor.read_text(encoding='utf-8').strip().split('\n\n')
                    if (fields := raw.splitlines())}
        checksum = digest(release / dll)
        if checksum != digest(args.sdk / 'bin' / dll):
            raise ValueError(f'The deployed {dll} differs from the SDK copy.')
        if any(dll not in observed_imports[owner] for owner in importers):
            raise ValueError(f'Could not confirm all declared imports of {dll}.')
        version = metadata['%VERSION%'][0]
        components.append(dict(name=name, version=version.rsplit('-', 1)[0], package_version=version,
                               licenses=metadata['%LICENSE%'], file=dll, sha256=checksum, relation=relation,
                               importers=importers,
                               source='https://packages.msys2.org/package/' + metadata['%NAME%'][0]))

    ntl = args.ntl_dir.resolve()
    header = (ntl / 'include/NTL/version.h').read_text(encoding='utf-8')
    version = re.search(r'NTL_VERSION\s+"([^"]+)"', header)[1]
    cmake = (ROOT / 'source/3FA/CMakeLists.txt').read_text(encoding='utf-8')
    if '${NTL_LIBRARY}' not in cmake:
        raise ValueError('NTL linkage is missing from the recorded CMake configuration.')
    components.append(dict(name='NTL', version=version, licenses=['LGPL-2.1-or-later'],
                           file='algorithms/RSA-32768/lib/libntl.a', sha256=digest(ntl / 'lib/libntl.a'),
                           relation='direct-static', importers=[], source='https://libntl.org/download.html'))

    time = datetime.now().astimezone().isoformat(timespec='seconds')
    write(args.output, 'binary-imports.json',
          {'build': 'build-windows/3FA.exe', 'sha256': digest(release / '3FA.exe'), 'imports': observed_imports})
    write(args.output, 'component-evidence.json', {'checked_at': time, 'components': components})
    specs = [{'type': 'library', 'bom-ref': row['name'], 'name': row['name'], 'version': row['version'],
              'hashes': [{'alg': 'SHA-256', 'content': row['sha256']}],
              'licenses': [{'license': {'name': license_name}} for license_name in row['licenses']],
              'externalReferences': [{'type': 'website', 'url': row['source']}]}
             for row in components]
    write(args.output, 'sbom.cdx.json',
          {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
           'metadata': {'timestamp': time, 'component': {'type': 'application', 'name': '3FA', 'bom-ref': '3FA'}},
           'components': specs,
           'dependencies': [{'ref': name, 'dependsOn': links} for name, links in DEPENDENCIES.items()]})
    for row in components:
        print(f"{row['name']} {row['version']} ({row['relation']})")


if __name__ == '__main__':
    main()
