#!/usr/bin/env python3
"""Opção A em contêiner: configuração, PKI persistente e supervisão de serviços."""
import argparse
import datetime as dt
import hashlib
import html
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time


class Failure(RuntimeError):
    pass


def command(args, capture=True, timeout=45, allow=(0,)):
    result = subprocess.run([str(x) for x in args], text=True, capture_output=capture,
                            timeout=timeout, env=dict(os.environ, LC_ALL='C'))
    if result.returncode not in allow:
        detail = (result.stderr or result.stdout or '').strip() if capture else ''
        raise Failure(f'{args[0]} falhou ({result.returncode}): {detail}')
    return result.stdout.strip() if capture else result.returncode


def atomic(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'w') as stream:
            stream.write(text)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def name(value):
    value = value.lower().rstrip('.')
    if len(value) > 253 or '.' not in value or any(not re.fullmatch(
            r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in value.split('.')):
        raise Failure('Nome DNS inválido: ' + value)
    return value


def configuration(environ=None):
    e = os.environ if environ is None else environ
    domain = name(e.get('LAB_DOMAIN', 'www.apachehttps.com.br'))
    hostname = name(e.get('LAB_HOSTNAME', 'srv.apachehttps.com.br'))
    ip = ipaddress.IPv4Address(e.get('LAB_PUBLIC_IP', '127.0.0.1'))
    if ip.is_unspecified or ip.is_multicast or str(ip) == '255.255.255.255':
        raise Failure('LAB_PUBLIC_IP precisa ser o IP de acesso do hospedeiro, não 0.0.0.0.')
    zone = hostname.split('.', 1)[1]
    if not domain.endswith('.' + zone):
        raise Failure('O domínio do site precisa estar na zona do hostname.')
    return dict(domain=domain, hostname=hostname, ip=str(ip), zone=zone)


class PKI:
    def __init__(self, root, secret, config):
        self.root = Path(root)
        self.secret = Path(secret)
        self.config = config

    def run(self, *args, **kwargs):
        return command(args, **kwargs)

    def verify(self, cert=None, crl=True):
        args = ['openssl', 'verify', '-CAfile', self.root / 'ca.crt']
        if crl:
            args += ['-CRLfile', self.root / 'ca.crl.pem', '-crl_check']
        args += ['-purpose', 'sslserver', '-verify_hostname', self.config['domain'],
                 cert or self.root / 'servidor.crt']
        command(args)

    def pair(self, cert, key, encrypted=False):
        a = self.run('openssl', 'x509', '-in', cert, '-pubkey', '-noout')
        args = ['openssl', 'pkey', '-in', key, '-pubout']
        if encrypted:
            args += ['-passin', 'file:' + str(self.secret)]
        b = self.run(*args)
        if a != b:
            raise Failure('Certificado e chave não correspondem.')

    def ca_config(self):
        r = self.root
        return f'''[ ca ]
default_ca = local
[ local ]
database = {r}/index.txt
new_certs_dir = {r}
certificate = {r}/ca.crt
private_key = {r}/ca.key
default_md = sha256
default_crl_days = 30
crlnumber = {r}/crlnumber
crl_extensions = crl_ext
unique_subject = no
[ crl_ext ]
authorityKeyIdentifier = keyid:always
'''

    def ensure(self):
        import fcntl
        if not self.secret.is_file() or len(self.secret.read_bytes().strip()) < 12:
            raise Failure('Secret ca_password ausente ou curto. Use python3 docker/preparar.py.')
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)
        with (self.root / '.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return self._ensure()

    def _ensure(self):
        r = self.root
        state = r / 'estado.json'
        assets = [r / n for n in ('ca.key', 'ca.crt', 'servidor.key', 'servidor.crt',
                                  'index.txt', 'crlnumber', 'ca-crl.conf', 'ca.srl')]
        if state.exists():
            saved = json.loads(state.read_text())
            if saved['config'] != self.config:
                raise Failure('Domínio/IP diferente do volume existente. Preserve a CA e planeje a migração; não será substituída.')
            if not all(p.is_file() for p in assets):
                raise Failure('PKI parcial no volume. Restaure o backup; não será recriada por cima.')
        else:
            if any(r.iterdir()) and any(p.name != '.lock' for p in r.iterdir()):
                raise Failure('Volume possui estado sem manifesto. Inspecione/restaure antes de prosseguir.')
            self.run('openssl', 'req', '-x509', '-newkey', 'rsa:3072', '-sha256',
                     '-days', '3650', '-passout', 'file:' + str(self.secret),
                     '-keyout', r / 'ca.key', '-out', r / 'ca.crt',
                     '-subj', '/C=BR/O=Grupo 2/OU=Docker/CN=Grupo 2 CA Interna Docker',
                     '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                     '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
                     '-addext', 'subjectKeyIdentifier=hash')
            self.run('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt',
                     'rsa_keygen_bits:3072', '-out', r / 'servidor.key')
            atomic(r / 'index.txt', '')
            atomic(r / 'crlnumber', '1000\n')
            atomic(r / 'ca-crl.conf', self.ca_config())
            self.issue()
            self.crl()
            saved = dict(config=self.config, zone_serial=int(dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d')) * 100 + 1)
            atomic(state, json.dumps(saved, indent=2) + '\n')
        self.pair(r / 'ca.crt', r / 'ca.key', encrypted=True)
        # A raiz não é renovada automaticamente; exigiria nova confiança nos clientes.
        if self.run('openssl', 'x509', '-in', r / 'ca.crt', '-noout', '-checkend', '0',
                    capture=False, allow=(0, 1)):
            raise Failure('CA vencida; rotação de confiança precisa ser planejada.')
        changed = False
        if self.run('openssl', 'x509', '-in', r / 'servidor.crt', '-noout', '-checkend',
                    str(30 * 86400), capture=False, allow=(0, 1)):
            self.issue()
            changed = True
        if not (r / 'ca.crl.pem').exists() or self.crl_due():
            self.crl()
        self.pair(r / 'servidor.crt', r / 'servidor.key')
        self.verify()
        return changed

    def issue(self):
        r, c = self.root, self.config
        self.run('openssl', 'req', '-new', '-sha256', '-key', r / 'servidor.key',
                 '-out', r / 'servidor.csr', '-subj', '/C=BR/O=Grupo 2/CN=' + c['domain'])
        atomic(r / 'servidor.ext', 'basicConstraints=critical,CA:FALSE\n'
               'keyUsage=critical,digitalSignature,keyEncipherment\n'
               'extendedKeyUsage=serverAuth\n'
               f'subjectAltName=DNS:{c["domain"]},DNS:{c["hostname"]},IP:{c["ip"]}\n'
               'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n'
               f'crlDistributionPoints=URI:http://{c["domain"]}/pki/grupo2-ca.crl\n')
        candidate = r / 'servidor.novo.crt'
        self.run('openssl', 'x509', '-req', '-in', r / 'servidor.csr',
                 '-CA', r / 'ca.crt', '-CAkey', r / 'ca.key',
                 '-passin', 'file:' + str(self.secret), '-CAcreateserial',
                 '-days', '365', '-sha256', '-extfile', r / 'servidor.ext', '-out', candidate)
        self.verify(candidate, crl=False)
        self.pair(candidate, r / 'servidor.key')
        self.run('openssl', 'ca', '-config', r / 'ca-crl.conf', '-passin',
                 'file:' + str(self.secret), '-valid', candidate)
        candidate.chmod(0o644)
        os.replace(candidate, r / 'servidor.crt')

    def crl_due(self):
        text = self.run('openssl', 'crl', '-in', self.root / 'ca.crl.pem', '-noout', '-nextupdate')
        expires = dt.datetime.strptime(text.split('=', 1)[1], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=dt.timezone.utc)
        return expires <= dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=7)

    def crl(self):
        target = self.root / 'ca.crl.nova.pem'
        self.run('openssl', 'ca', '-config', self.root / 'ca-crl.conf', '-passin',
                 'file:' + str(self.secret), '-gencrl', '-out', target)
        self.run('openssl', 'crl', '-in', target, '-noout', '-verify', '-CAfile', self.root / 'ca.crt')
        os.replace(target, self.root / 'ca.crl.pem')


def dns_files(config, serial):
    c = config
    reverse = '.'.join(c['ip'].split('.')[:3][::-1]) + '.in-addr.arpa'
    soa = f'@ IN SOA {c["hostname"]}. admin.{c["zone"]}. ( {serial} 3600 1800 604800 300 )\n@ IN NS {c["hostname"]}.\n'
    forward = '$TTL 300\n' + soa + f'@ IN A {c["ip"]}\n{c["hostname"].split(".")[0]} IN A {c["ip"]}\n'
    if c['domain'] != c['hostname']:
        forward += c['domain'][:-len(c['zone']) - 1] + f' IN CNAME {c["hostname"]}.\n'
    ptr = '$TTL 300\n' + soa + c['ip'].split('.')[-1] + f' IN PTR {c["hostname"]}.\n'
    named = f'''options {{
    directory "/var/named";
    listen-on port 53 {{ any; }};
    listen-on-v6 {{ none; }};
    allow-query {{ any; }};
    allow-transfer {{ none; }};
    recursion no;
    dnssec-validation yes;
    pid-file "/run/named/named.pid";
    session-keyfile "/run/named/session.key";
    managed-keys-directory "/var/named/dynamic";
    include "/etc/crypto-policies/back-ends/bind.config";
}};
zone "{c['zone']}" IN {{ type master; file "grupo2-direta.zone"; }};
zone "{reverse}" IN {{ type master; file "grupo2-reversa.zone"; }};
controls {{ }};
'''
    return named, forward, ptr


def http_config(config):
    c = config
    return f'''<VirtualHost *:80>
    ServerName {c['domain']}
    ServerAlias {c['hostname']}
    DocumentRoot /var/www/html
    RedirectMatch permanent "^/(?!pki/)(.*)$" "https://{c['domain']}/$1"
    <Directory /var/www/html/pki>
        Options -Indexes
        AllowOverride None
        Require all granted
        AddType application/pkix-crl .crl
    </Directory>
    ErrorLog /proc/self/fd/2
    CustomLog /proc/self/fd/1 combined
</VirtualHost>
'''


def ssl_config(original, config, root):
    matches = list(re.finditer(r'<VirtualHost\s+(?:_default_|\*):443>.*?</VirtualHost>', original, re.S))
    if len(matches) != 1:
        raise Failure('ssl.conf do pacote mudou: esperado um VirtualHost padrão :443.')
    match = matches[0]
    body = match.group(0)
    values = {'SSLCertificateFile': str(root / 'servidor.crt'),
              'SSLCertificateKeyFile': str(root / 'servidor.key'),
              'ServerName': config['domain'], 'ServerAlias': config['hostname'],
              'DocumentRoot': '/var/www/html'}
    for directive, value in values.items():
        body, n = re.subn(r'(?m)^[ \t]*' + directive + r'\s+[^\n]+$', directive + ' ' + value, body)
        if not n:
            body = body.replace('\n', '\n' + directive + ' ' + value + '\n', 1)
    body = body.replace('</VirtualHost>', '''<Directory /var/www/html>
    Options -Indexes
    AllowOverride None
    Require all granted
</Directory>
</VirtualHost>''')
    return original[:match.start()] + body + original[match.end():]


def publish_crl(pki):
    public = Path('/var/www/html/pki')
    public.mkdir(exist_ok=True, mode=0o755)
    public.chmod(0o755)
    candidate = public / 'grupo2-ca.crl.nova'
    pki.run('openssl', 'crl', '-in', pki.root / 'ca.crl.pem', '-outform', 'DER', '-out', candidate)
    candidate.chmod(0o644)
    os.replace(candidate, public / 'grupo2-ca.crl')
    atomic(public / 'grupo2-ca.crt', (pki.root / 'ca.crt').read_text(), 0o644)


def configure(pki):
    import grp
    c = pki.config
    serial = json.loads((pki.root / 'estado.json').read_text())['zone_serial']
    named, forward, ptr = dns_files(c, serial)
    for path, content in [(Path('/etc/named.conf'), named),
                          (Path('/var/named/grupo2-direta.zone'), forward),
                          (Path('/var/named/grupo2-reversa.zone'), ptr)]:
        atomic(path, content, 0o640)
        os.chown(path, 0, grp.getgrnam('named').gr_gid)
    ssl = Path('/etc/httpd/conf.d/ssl.conf')
    # A camada da imagem permanece a referência de política do pacote.
    base = Path('/etc/httpd/conf.d/ssl.conf.grupo2-base')
    if not base.exists():
        atomic(base, ssl.read_text(), 0o644)
    atomic(ssl, ssl_config(base.read_text(), c, pki.root), 0o644)
    atomic(Path('/etc/httpd/conf.d/grupo2-http.conf'), http_config(c), 0o644)
    atomic(Path('/var/www/html/index.html'), f'''<!doctype html>
<html lang="pt-BR"><meta charset="utf-8"><title>Grupo 2 — Docker HTTPS</title>
<h1>Grupo 2 — Apache com HTTPS no Rocky Linux</h1>
<p>Opção A em Docker: CA interna e BIND.</p>
<p>Site: {html.escape(c['domain'])}</p></html>
''', 0o644)
    publish_crl(pki)
    command(['named-checkconf', '-z'])
    command(['httpd', '-t'])


def health(pki):
    c = pki.config
    pki.verify()
    for extra in ([], ['+tcp']):
        result = command(['dig', '@127.0.0.1', c['domain'], 'A', '+short', '+time=1', '+tries=1'] + extra)
        if c['ip'] not in result.splitlines():
            raise Failure('DNS não retornou o IP publicado.')
    ptr = command(['dig', '@127.0.0.1', '-x', c['ip'], '+short', '+time=1', '+tries=1'])
    if c['hostname'] + '.' not in ptr.splitlines():
        raise Failure('PTR incorreto.')
    common = ['curl', '--noproxy', '*', '--silent', '--show-error', '--fail',
              '--connect-timeout', '2', '--max-time', '5',
              '--cacert', pki.root / 'ca.crt', '--resolve', c['domain'] + ':443:127.0.0.1',
              '--resolve', c['domain'] + ':80:127.0.0.1']
    for scheme, flags, expected in [('https', '-I', ['200']), ('http', '-IL', ['301', '200'])]:
        out = command(common + [flags, scheme + '://' + c['domain'] + '/'], timeout=8)
        if re.findall(r'HTTP/\S+\s+(\d{3})', out) != expected:
            raise Failure('Status HTTP inesperado.')
    out = command(['curl', '--noproxy', '*', '-sS', '--max-time', '3', '-I', 'http://127.0.0.1/pki/grupo2-ca.crl'])
    if not re.search(r'(?im)^Content-Type:\s*application/pkix-crl\s*$', out) or ' 200 ' not in out:
        raise Failure('Publicação CRL inválida.')


def serve(pki):
    pki.ensure()
    configure(pki)
    print('PKI pronta. SHA-256 da CA pública:', hashlib.sha256((pki.root / 'ca.crt').read_bytes()).hexdigest(), flush=True)
    children = []
    stopping = False
    def stop(*_):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        children.append(subprocess.Popen(['named', '-g', '-u', 'named', '-c', '/etc/named.conf']))
        children.append(subprocess.Popen(['httpd', '-DFOREGROUND']))
        maintenance = time.monotonic() + 3600
        while not stopping:
            if any(p.poll() is not None for p in children):
                raise Failure('Um serviço encerrou; o contêiner será encerrado para recuperação.')
            if time.monotonic() >= maintenance:
                changed = pki.ensure()
                publish_crl(pki)
                if changed:
                    command(['httpd', '-k', 'graceful'])
                maintenance = time.monotonic() + 3600
            time.sleep(1)
    finally:
        for process in children:
            if process.poll() is None:
                process.terminate()
        for process in children:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['serve', 'health'], nargs='?', default='serve')
    args = parser.parse_args()
    os.umask(0o077)
    pki = PKI('/var/lib/rocky-https/pki', '/run/secrets/ca_password', configuration())
    try:
        if args.action == 'health':
            health(pki)
            print('DNS UDP/TCP/PTR, certificado/CRL e HTTP/HTTPS aprovados.')
        else:
            serve(pki)
        return 0
    except (Failure, OSError, ValueError, subprocess.SubprocessError) as error:
        print('FALHA:', error, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
