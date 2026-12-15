#!/usr/bin/env python3
"""Fail-closed RI package-admission probe for a generated .scapng archive."""
import argparse, json, os, pathlib, subprocess, sys, tempfile

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ri', required=True, help='pinned scap-ri executable')
    ap.add_argument('--package', required=True, help='.scapng archive or extracted package directory')
    ap.add_argument('--store', help='content store (default: temporary directory)')
    ap.add_argument('--require-signature', action='store_true')
    args = ap.parse_args()
    ri = pathlib.Path(args.ri); package = pathlib.Path(args.package)
    if not ri.is_file() or not os.access(ri, os.X_OK):
        raise SystemExit(f'RI executable is not executable: {ri}')
    if not package.exists():
        raise SystemExit(f'package does not exist: {package}')
    with tempfile.TemporaryDirectory(prefix='scapng-ri-admission-') as tmp:
        store = pathlib.Path(args.store) if args.store else pathlib.Path(tmp) / 'store'
        cmd = [str(ri), 'install', '--package', str(package), '--store', str(store), '--skip-answers', '--output-format', 'json', '--progress', 'off']
        if not args.require_signature:
            cmd.append('--allow-unsigned')
        proc = subprocess.run(cmd, text=True, capture_output=True)
        if proc.returncode != 0:
            print(proc.stdout, end=''); print(proc.stderr, end='', file=sys.stderr)
            raise SystemExit(proc.returncode)
        rows = []
        for line in proc.stdout.splitlines():
            try: rows.append(json.loads(line))
            except json.JSONDecodeError: pass
        if not rows or any(row.get('state') != 'active' for row in rows):
            raise SystemExit(f'RI did not report active package admission: {proc.stdout!r}')
        print(json.dumps({'format': 'scap-ng-tools/ri-package-admission/1', 'ri': str(ri), 'package': str(package), 'admitted': rows}, sort_keys=True))

if __name__ == '__main__': main()
