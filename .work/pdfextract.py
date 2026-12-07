import re, zlib

data = open('/workspaces/Test3/00_START_HERE.pdf', 'rb').read()
out = []
for m in re.finditer(rb'stream\r?\n', data):
    s = m.end()
    e = data.find(b'endstream', s)
    try:
        d = zlib.decompress(data[s:e]).decode('latin-1')
    except Exception:
        continue
    strings = re.findall(r'\((?:[^()\\]|\\.)*\)', d)
    if strings:
        txt = ''.join(x[1:-1] for x in strings)
        txt = txt.replace('\\(', '(').replace('\\)', ')').replace('\\\\', '\\')
        out.append(txt)
open('/workspaces/Test3/.work/pdf.txt', 'w').write('\n===== PAGE =====\n'.join(out))
print('chars:', sum(len(x) for x in out))
print('\n===== PAGE =====\n'.join(out)[:6000])
