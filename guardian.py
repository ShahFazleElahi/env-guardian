import argparse, json, os, re
from pathlib import Path

SKIP={'.git','node_modules','.venv','venv','dist','build','.next','__pycache__'}
RULES={
 'private-key':re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----'),
 'github-token':re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b'),
 'aws-access-key':re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
 'credential-url':re.compile(r'\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/]+:[^\s@]+@'),
}
ASSIGN=re.compile(r"""(?i)\b([A-Z_][A-Z0-9_]*)\s*[:=]\s*["']?([^\s"'#,;]{8,})""")
def scan(root):
    root=Path(root).resolve(); out=[]
    if not root.is_dir(): raise ValueError('expected a directory')
    for directory, dirs, files in os.walk(root):
        dirs[:]=sorted(d for d in dirs if d not in SKIP and not (Path(directory)/d).is_symlink())
        for name in sorted(files):
            p=Path(directory)/name
            try:
                if p.is_symlink() or not p.is_file() or p.stat().st_size>1024*1024: continue
                raw=p.read_bytes()
                if b'\x00' in raw: continue
                text=raw.decode('utf-8')
            except (OSError,UnicodeError): continue
            for n,line in enumerate(text.splitlines(),1):
                rules=[key for key,pat in RULES.items() if pat.search(line)]
                for match in ASSIGN.finditer(line):
                    if not any(k in match.group(1).upper() for k in ("TOKEN","SECRET","PASSWORD","API_KEY","PRIVATE_KEY")): continue
                    value=match.group(2).lower()
                    if not value.startswith(('process.env','os.environ','${','<','example','placeholder','changeme','your_','dummy','replace','test_')):
                        rules.append('sensitive-assignment')
                for rule in sorted(set(rules)):
                    out.append({'file':str(p.relative_to(root)),'line':n,'rule':rule})
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('directory'); a=p.parse_args()
    try: result=scan(a.directory)
    except ValueError as e: p.error(str(e))
    print(json.dumps(result,indent=2)); return int(bool(result))
if __name__=='__main__': raise SystemExit(main())
