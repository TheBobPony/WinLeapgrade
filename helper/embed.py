"""Embed upgshim.dll and upgshim64.dll in ../patch_setup.py. Run after build.cmd."""
import base64, os, re, textwrap, zlib
here = os.path.dirname(os.path.abspath(__file__))
path = os.path.join(here, "..", "patch_setup.py")
src = open(path, encoding="utf-8").read()
for name, dll in (("HELPER_B64", "upgshim.dll"), ("HELPER64_B64", "upgshim64.dll")):
    blob = base64.b64encode(zlib.compress(open(os.path.join(here, dll), "rb").read(), 9)).decode()
    text = '%s = """\n%s\n"""' % (name, "\n".join(textwrap.wrap(blob, 96)))
    src, n = re.subn(name + r' = """.*?"""', lambda m: text, src, count=1, flags=re.S)
    print(dll, "embedded" if n else "NOT embedded", len(blob), "characters")
open(path, "w", encoding="utf-8", newline="\n").write(src)