"""Offline secure-wake regressions: real portable C, simulated USB and loopback TLS.
SPDX-License-Identifier: GPL-3.0-only. Never contacts a board or sends UDP wakes.
"""
from pathlib import Path
import argparse
import os
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--browser', action='store_true', help='Also run fictional management-page browser cases')
    args = parser.parse_args()
    source = ROOT / ('firmware/secure-wake' if (ROOT / 'firmware/secure-wake').is_dir() else 'main')
    tests = ROOT / ('tests/secure_wake' if (ROOT / 'tests/secure_wake').is_dir() else 'tests')
    cjson = os.environ.get('CJSON_SOURCE')
    if not cjson:
        candidate = ROOT / 'managed_components/espressif__cjson/cJSON/cJSON.c'
        if candidate.is_file(): cjson = str(candidate)
    flags = ['-std=c11','-Wall','-Wextra','-Werror','-Wpedantic','-g','-I',str(source)]
    if source.name == 'secure-wake':
        flags += ['-I',str(ROOT/'artifacts/secure-wake-318-service/main')]
    if os.environ.get('SECURE_WAKE_SANITIZE') == '1':
        if os.name == 'nt': raise SystemExit('Use Linux for secure-wake ASan/UBSan; do not report Windows sanitizers as passing')
        flags += ['-fsanitize=address,undefined','-fno-omit-frame-pointer']
    decoder = [str(source/'sw_credentials.c'),str(source/'sw_protocol.c'),str(tests/'test_sw_protocol.c')]
    if cjson:
        flags += ['-I',str(Path(cjson).parent)]
        decoder.append(cjson)
    else:
        flags += ['-I','/usr/include/cjson']
        decoder.append('-lcjson')
    jobs = [
        ('credentials',[str(source/'sw_credentials.c'),str(tests/'test_sw_credentials.c'),'-lcrypto']),
        ('protocol',decoder),
        ('admin-security',[str(tests/'test_sw_admin_security.c')]),
    ]
    with tempfile.TemporaryDirectory(prefix='secure-wake-') as directory:
        for name, inputs in jobs:
            binary = Path(directory)/(name+('.exe' if os.name=='nt' else ''))
            subprocess.run([os.environ.get('CC','gcc'),*flags,*inputs,'-o',str(binary)],check=True)
            subprocess.run([str(binary)],check=True)
    patterns = ['test_secure_clients.py','test_renewal.py']
    if args.browser: patterns.append('test_admin_page.py')
    for pattern in patterns:
        subprocess.run([sys.executable,'-m','unittest','discover','-s',str(tests),'-p',pattern,'-v'],check=True)
    print('PASS: secure wake C permissions/protocol/admin boundaries and offline client/renewal tests'+(' plus fictional browser management' if args.browser else ''))

if __name__=='__main__':main()
