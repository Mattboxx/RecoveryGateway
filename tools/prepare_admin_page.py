"""Generate the self-contained HTTPS wake-management page; no device access."""
from pathlib import Path
import gzip
import hashlib
import re

ROOT = Path(__file__).resolve().parents[1]


def assemble():
    canonical = ROOT / 'firmware/secure-wake/web'
    web = canonical if canonical.is_dir() else ROOT / 'main/wake_access'
    library = (web / 'vendor/qrcode.js').read_bytes()
    if hashlib.sha256(library).hexdigest() != '18ae399f81182bc9de916e9c77b195df20cc58d6f2d55a62b085a299f1bf1780':
        raise ValueError('Unexpected QR library; review dependency before embedding')
    page = (web / 'manage.html').read_text(encoding='utf-8')
    assert page.count('/*__QR_LIBRARY__*/') == 1
    if canonical.is_dir():
        stock = (web / 'stock-dashboard.css').read_bytes()
        if hashlib.sha256(stock).hexdigest() != '9378263dee3997780647a306ffeb78186b4fc170a7c8fbcd1513f506c42ba333':
            raise ValueError('Unexpected stock stylesheet; review before updating the pinned copy')
    else:
        # Upstream builds share the current dashboard tokens/components instead
        # of maintaining a second stylesheet. No network asset is fetched.
        dashboard = (ROOT / 'main/index.html').read_text(encoding='utf-8')
        styles = re.findall(r'<style>(.*?)</style>', dashboard, re.S)
        if len(styles) != 1:
            raise ValueError('Expected one stock dashboard stylesheet')
        stock = styles[0].encode('utf-8')
    assert page.count('/*__STOCK_STYLE__*/') == 1
    page = page.replace('/*__STOCK_STYLE__*/', stock.decode('utf-8'))
    page = page.replace('/*__QR_LIBRARY__*/', library.decode('utf-8'))
    return page


def generate(destination):
    page = assemble()
    data = gzip.compress(page.encode('utf-8'), mtime=0)
    content = '/* Generated HTTPS management page. SPDX-License-Identifier: GPL-3.0-only */\n'
    content += '#pragma once\nstatic const unsigned char sw_admin_page[] = {\n'
    content += '\n'.join(','.join(str(v) for v in data[i:i+32])+',' for i in range(0,len(data),32))
    content += '\n};\n'
    destination = Path(destination)
    if not destination.exists() or destination.read_text(encoding='utf-8') != content:
        destination.write_text(content, encoding='utf-8')


if __name__ == '__main__':
    import sys
    generate(sys.argv[1])
