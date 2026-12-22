#!/usr/bin/env python3
"""Testes de saúde e acesso pelas portas publicadas; sem instalar confiança no host."""
import argparse
import hashlib
import http.client
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import time

from servidor import configuration

ROOT = Path(__file__).resolve().parents[1]


def compose(*args, timeout=120):
    return subprocess.run(['docker', 'compose', *args], cwd=ROOT, text=True,
                          capture_output=True, timeout=timeout)


def wait():
    for _ in range(60):
        result = compose('exec', '-T', 'servidor', 'python3', '/app/docker/servidor.py', 'health', timeout=20)
        if result.returncode == 0:
            return
        time.sleep(2)
    logs = compose('logs', '--tail', '30')
    raise RuntimeError('Serviço não ficou saudável.\n' + logs.stdout + logs.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reiniciar', action='store_true', help='Reiniciar só este serviço e conferir persistência')
    args = parser.parse_args()
    result = compose('config', '--format', 'json')
    if result.returncode:
        raise RuntimeError(result.stderr)
    settings = json.loads(result.stdout)['services']['servidor']['environment']
    c = configuration(settings)
    wait()
    folder = ROOT / 'exportados'
    folder.mkdir(exist_ok=True)
    ca = folder / 'grupo2-ca.crt'
    result = compose('cp', 'servidor:/var/lib/rocky-https/pki/ca.crt', str(ca))
    if result.returncode:
        raise RuntimeError(result.stderr)
    fingerprint = hashlib.sha256(ca.read_bytes()).hexdigest()
    report = dict(config=c, ca_sha256=fingerprint, saude_interna='OK', dns_hospedeiro='PENDENTE: usar cliente Windows/Mint ou dig')
    if shutil.which('dig'):
        for extra in ([], ['+tcp']):
            out = subprocess.run(['dig', '@' + c['ip'], c['domain'], 'A', '+short', '+time=2', '+tries=1'] + extra,
                                 capture_output=True, text=True, timeout=10)
            if out.returncode or c['ip'] not in out.stdout.splitlines():
                raise RuntimeError('DNS publicado não retornou o IP esperado.')
        out = subprocess.run(['dig', '@' + c['ip'], '-x', c['ip'], '+short', '+time=2', '+tries=1'],
                             capture_output=True, text=True, timeout=10)
        if out.returncode or c['hostname'] + '.' not in out.stdout.splitlines():
            raise RuntimeError('PTR publicado incorreto.')
        report['dns_hospedeiro'] = 'OK: UDP/TCP/PTR'
    context = ssl.create_default_context(cafile=str(ca))
    with socket.create_connection((c['ip'], 443), timeout=10) as plain:
        with context.wrap_socket(plain, server_hostname=c['domain']) as tls:
            tls.sendall(('HEAD / HTTP/1.1\r\nHost: ' + c['domain'] + '\r\nConnection: close\r\n\r\n').encode())
            response = http.client.HTTPResponse(tls, method='HEAD')
            response.begin()
            if response.status != 200:
                raise RuntimeError('HTTPS publicado não retornou 200.')
    report['https_publicado'] = 'OK: TLS com CA/hostname verificados, HTTP 200'
    conn = http.client.HTTPConnection(c['ip'], 80, timeout=10)
    try:
        conn.request('HEAD', '/', headers={'Host': c['domain']})
        response = conn.getresponse()
        if response.status != 301 or response.getheader('Location') != 'https://' + c['domain'] + '/':
            raise RuntimeError('Redirecionamento publicado incorreto.')
        response.read()
        conn.request('HEAD', '/pki/grupo2-ca.crl', headers={'Host': c['domain']})
        response = conn.getresponse()
        if response.status != 200 or (response.getheader('Content-Type') or '').split(';')[0] != 'application/pkix-crl':
            raise RuntimeError('CRL publicada incorreta.')
        report['http_crl'] = 'OK: 301 canônico e CRL 200 por HTTP'
    finally:
        conn.close()
    if args.reiniciar:
        result = compose('restart', 'servidor')
        if result.returncode:
            raise RuntimeError(result.stderr)
        wait()
        out = compose('exec', '-T', 'servidor', 'sha256sum', '/var/lib/rocky-https/pki/ca.crt')
        if out.returncode or out.stdout.split()[0] != fingerprint:
            raise RuntimeError('CA diferente após reiniciar.')
        report['persistencia'] = 'OK: CA preservada após restart'
    else:
        report['persistencia'] = 'PENDENTE: repetir com --reiniciar'
    (folder / 'resultado-docker.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print('FALHA:', error, file=sys.stderr)
        sys.exit(1)
