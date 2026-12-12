import argparse
import os
from pathlib import Path
import re
from subprocess import PIPE, STDOUT, run
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
ALGORITHMS = ROOT / 'source/3FA/algorithms'
DEFAULT_VCVARS = Path('C:/Program Files (x86)/Microsoft Visual Studio/18/BuildTools'
                      '/VC/Auxiliary/Build/vcvars64.bat')


def build(command, work, log, env=None):
    result = run(command, cwd=work, env=env, stdout=PIPE, stderr=STDOUT, timeout=100)
    log.write_bytes(result.stdout)
    result.check_returncode()


def asan(args, work):
    env = dict(os.environ, RBPO_VCVARS_PATH=str(args.vcvars.resolve()), ASAN_OPTIONS='halt_on_error=1')
    setup = run('cmd.exe /d /c call "%RBPO_VCVARS_PATH%" >nul && set', stdout=PIPE, check=True, env=env)
    for line in setup.stdout.decode('utf-8', 'replace').splitlines():
        name, sep, value = line.partition('=')
        if name and sep:
            env[name] = value
    compiler = Path(env['VCToolsInstallDir']) / 'bin/Hostx64/x64/cl.exe'
    exe = work / 'core-test.exe'
    build([compiler, '/nologo', '/std:c++17', '/EHsc', '/O1', '/Zi', '/fsanitize=address',
           f'/I{ALGORITHMS / "Kuznechik/include/constants"}', f'/I{ALGORITHMS / "Stribog/standard"}',
           ROOT / 'tests/core_test.cpp',
           ALGORITHMS / 'Kuznechik/src/constants/kuznechik_constants.cpp',
           ALGORITHMS / 'Kuznechik/src/constants/kuznechik_constants_data.cpp',
           ALGORITHMS / 'Stribog/standard/stribog.cpp', f'/Fe:{exe}'], work, args.output / 'asan-build.log', env)
    imports = run(['objdump.exe', '-p', exe], cwd=work, stdout=PIPE, check=True).stdout
    dll = re.search(rb'DLL Name: .*asan_dynamic[^\s]+', imports)[0]
    tests = run([exe], cwd=work, env=env, stdout=PIPE, stderr=STDOUT, timeout=40)
    header = f'MSVC toolset {compiler.parts[-5]}; /fsanitize=address\n'.encode()
    return tests, header + dll + b'\n' + tests.stdout, 'asan-core.log'


def rsa(args, work):
    sources = ALGORITHMS / 'RSA-32768'
    ntl = args.ntl_dir.resolve()
    exe = work / 'rsa-test.exe'
    # A standalone project root ensures that fixture keys stay in the temporary directory.
    (work / 'CMakeLists.txt').write_text('# RSA test fixture\n', encoding='utf-8')
    (work / 'rsa_keys').mkdir()
    (work / 'generated_primes').mkdir()
    build(['g++.exe', '-std=c++17', '-O2', '-DOPENSSL_FOUND', f'-I{sources}', f'-I{ntl / "include"}',
           ROOT / 'tests/rsa_test.cpp',
           *(sources / name for name in ('RSACrypto.cpp', 'RSAKeyManager.cpp', 'PrimeFileManager.cpp')),
           ntl / 'lib/libntl.a', '-lcrypto', '-lgmp', '-pthread', '-o', exe], work, args.output / 'rsa-build.log')
    tests = run([exe], cwd=work, stdout=PIPE, stderr=STDOUT, timeout=60)
    checks = [line for line in tests.stdout.splitlines() if line.startswith((b'PASS RSA', b'FAIL RSA'))]
    if not checks:
        raise RuntimeError('No RSA test result was printed.')
    return tests, b'\n'.join(checks) + b'\n', 'rsa-roundtrip.log'


def main():
    parser = argparse.ArgumentParser(description='Run the core AddressSanitizer or RSA round-trip checks.')
    modes = parser.add_subparsers(dest='mode', required=True)
    native = modes.add_parser('asan')
    native.add_argument('--vcvars', type=Path, default=DEFAULT_VCVARS)
    rsa_test = modes.add_parser('rsa')
    rsa_test.add_argument('--ntl-dir', type=Path, required=True)
    for mode in (native, rsa_test):
        mode.add_argument('--output', type=Path, default=ROOT / 'build/extra-results')
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    builds = ROOT / 'build'
    builds.mkdir(exist_ok=True)
    check = asan if args.mode == 'asan' else rsa
    with TemporaryDirectory(dir=builds, prefix=args.mode + '-') as folder:
        process, output, filename = check(args, Path(folder))
        content = output + f'Process exit {process.returncode}\n'.encode()
        (args.output / filename).write_bytes(content)
        print(content.decode('utf-8', errors='replace'), end='')
        process.check_returncode()


if __name__ == '__main__':
    main()
