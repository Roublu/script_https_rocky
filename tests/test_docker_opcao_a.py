"""Testes locais de templates e PKI Docker; não simulam um build concluído."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'docker'))
import servidor as docker


class DockerConfiguration(unittest.TestCase):
    def test_default_and_vm_public_addresses(self):
        self.assertEqual(docker.configuration({})['ip'], '127.0.0.1')
        self.assertEqual(docker.configuration({'LAB_PUBLIC_IP': '192.168.20.50'})['ip'], '192.168.20.50')
        for value in ('0.0.0.0', '224.0.0.1', '255.255.255.255', 'bad'):
            with self.assertRaises((docker.Failure, ValueError)):
                docker.configuration({'LAB_PUBLIC_IP': value})

    def test_dns_is_authoritative_and_maps_published_ip(self):
        c = docker.configuration({'LAB_PUBLIC_IP': '192.168.20.50'})
        named, zone, ptr = docker.dns_files(c, 2026122201)
        self.assertIn('recursion no;', named)
        self.assertIn('20.168.192.in-addr.arpa', named)
        self.assertIn('srv IN A 192.168.20.50', zone)
        self.assertIn('www IN CNAME srv.apachehttps.com.br.', zone)
        self.assertIn('50 IN PTR srv.apachehttps.com.br.', ptr)

    def test_http_keeps_crl_on_http(self):
        text = docker.http_config(docker.configuration({}))
        self.assertIn('(?!pki/)', text)
        self.assertIn('application/pkix-crl', text)

    def test_ssl_preserves_distribution_policy(self):
        original = 'Listen 443 https\nSSLProtocol all -SSLv3\n<VirtualHost _default_:443>\nSSLEngine on\nSSLCertificateFile old.crt\nSSLCertificateKeyFile old.key\n</VirtualHost>\n'
        result = docker.ssl_config(original, docker.configuration({}), Path('/private/pki'))
        self.assertIn('SSLProtocol all -SSLv3', result)
        self.assertEqual(result.count('Listen 443'), 1)
        self.assertIn('SSLCertificateFile /private/pki/servidor.crt', result)


class DockerPKI(unittest.TestCase):
    def test_real_pki_reused_crl_signed_and_config_change_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            secret = root / 'secret'
            secret.write_text('temporary-functional-password\n')
            pki = docker.PKI(root / 'pki', secret, docker.configuration({}))
            with contextlib.redirect_stdout(io.StringIO()):
                pki.ensure()
                files = ['ca.key', 'ca.crt', 'servidor.key', 'servidor.crt', 'ca.srl', 'index.txt', 'crlnumber', 'estado.json']
                before = {n: hashlib.sha256((pki.root / n).read_bytes()).hexdigest() for n in files}
                pki.ensure()
            self.assertEqual(before, {n: hashlib.sha256((pki.root / n).read_bytes()).hexdigest() for n in files})
            pki.verify()
            self.assertFalse(pki.crl_due())
            pem = docker.command(['openssl', 'x509', '-in', pki.root / 'servidor.crt', '-noout', '-ext', 'crlDistributionPoints'])
            self.assertIn('http://www.apachehttps.com.br/pki/grupo2-ca.crl', pem)
            changed = docker.PKI(pki.root, secret, docker.configuration({'LAB_PUBLIC_IP': '192.168.20.50'}))
            with self.assertRaises(docker.Failure):
                changed.ensure()
            (pki.root / 'servidor.key').unlink()
            with self.assertRaises(docker.Failure):
                pki.ensure()

    def test_unknown_partial_volume_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            secret = root / 'secret'
            secret.write_text('temporary-functional-password\n')
            pki_root = root / 'pki'
            pki_root.mkdir()
            (pki_root / 'ca.key').write_text('existing private state')
            with self.assertRaises(docker.Failure):
                docker.PKI(pki_root, secret, docker.configuration({})).ensure()
            self.assertEqual((pki_root / 'ca.key').read_text(), 'existing private state')


if __name__ == '__main__':
    unittest.main()
