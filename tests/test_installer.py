import contextlib,io,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'lib'))
import installer as mod
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'clientes'))
import mint_client

CONFIG=dict(option='A',ip='192.168.20.50',network='192.168.20.0/24',hostname='srv.apachehttps.com.br',domain='www.apachehttps.com.br',internal_zone='apachehttps.com.br',reverse='20.168.192.in-addr.arpa',nat='enp0s3',hostonly='enp0s8',zone='public')
NAMED='''// options { fake }
options {
 listen-on port 53 { 127.0.0.1; };
 listen-on-v6 port 53 { any; };
 allow-query { any; };
 recursion yes;
 dnssec-validation yes;
 include "/etc/crypto-policies/back-ends/bind.config";
};
zone "apachehttps.com.br" IN { type master; file "old.zone"; };
zone "unrelated.example" IN { type master; file "keep.zone"; };
'''
class CoreTests(unittest.TestCase):
 def test_missing_openssl_does_not_block_entry_to_package_installation(self):
  inst=Mock();inst.state={'done':[]}
  with patch.object(mod.os,'geteuid',return_value=0),patch.object(mod.os,'umask'),patch.object(mod.sys.stdin,'isatty',return_value=True),patch.object(mod,'Path') as path,patch.object(mod,'Installer',return_value=inst),patch.object(mod.shutil,'which',side_effect=lambda cmd:None if cmd=='openssl' else '/usr/bin/'+cmd),patch('builtins.input',return_value='parar'),contextlib.redirect_stdout(io.StringIO()):
   path.return_value.read_text.return_value='ID="rocky"\nVERSION_ID="9.9"\n'
   self.assertEqual(mod.main(['--option','A']),0)
   inst.configure.assert_called_once()
 def test_stop_is_accepted_at_confirmation(self):
  with patch('builtins.input',return_value='parar'):
   with self.assertRaises(mod.Stop):mod.ask('Continuar?')
 def test_hosts_preserves_unrelated_aliases_comments_and_is_repeatable(self):
  original='127.0.0.1 localhost\n192.168.20.50 srv oldservice # keep\n10.1.1.5 srv.apachehtpps.com.br other # note\n::1 localhost6\n'
  result=mod.hosts_config(original,CONFIG['ip'],CONFIG['hostname'])
  for text in ('127.0.0.1 localhost','192.168.20.50 oldservice # keep','10.1.1.5 other # note','::1 localhost6'):self.assertIn(text,result)
  self.assertEqual(result,mod.hosts_config(result,CONFIG['ip'],CONFIG['hostname']))
  self.assertEqual(result.count('192.168.20.50 srv.apachehttps.com.br srv'),1)
 def test_crl_headers_require_200_and_actual_crl_content_type(self):
  mod.verify_http_headers('HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n',crl=True)
  mod.verify_http_headers('HTTP/1.1 301 Moved\nLocation: https://example/\n\nHTTP/2 200\n',redirect=True)
  for output in ('HTTP/1.1 301 Moved\nContent-Type: application/pkix-crl\n','HTTP/1.1 200 OK\nContent-Type: text/html\n',''):
   with self.assertRaises(mod.Failure):mod.verify_http_headers(output,crl=True)
 def test_basic_http_does_not_accept_redirect_as_success(self):
  with self.assertRaises(mod.Failure):mod.verify_http_headers('HTTP/1.1 301 Moved\n')
 def test_named_candidate_failure_does_not_replace_active_file(self):
  with tempfile.TemporaryDirectory() as d:
   inst=mod.Installer('A',Path(d)/'state');conf=Path(d)/'named.conf';conf.write_text('original')
   with patch.object(inst,'run',side_effect=mod.Failure('invalid candidate')):
    with self.assertRaises(mod.Failure),mod.transaction() as tx:
     inst.install_named_candidate(tx,conf,'invalid',os.getgid())
   self.assertEqual(conf.read_text(),'original')
   self.assertFalse(list(Path(d).glob('.named-candidato-*')))
 def test_stage4_rejected_candidate_does_not_restart_running_named(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);conf=root/'etc/named.conf';conf.parent.mkdir();conf.write_text(NAMED)
   (root/'var/named').mkdir(parents=True)
   inst=mod.Installer('A',root/'state');inst.c.update(CONFIG)
   def mapped(value):
    if isinstance(value,str) and (value.startswith('/etc/') or value=='/var/named'):return root/value.lstrip('/')
    return Path(value)
   def execute(args,**kwargs):
    if args[0]=='named-checkconf':raise mod.Failure('rejected candidate')
   with patch.object(mod,'Path',side_effect=mapped),patch.object(inst,'packages'),patch.object(inst,'run',side_effect=execute),patch.object(mod,'require'),patch.object(mod.grp,'getgrnam',return_value=Mock(gr_gid=os.getgid())),patch.object(mod.os,'chown'),patch.object(mod.subprocess,'run') as external,contextlib.redirect_stdout(io.StringIO()):
    with self.assertRaises(mod.Failure):inst.stage4()
   self.assertFalse(any(x.args[0][:2]==['systemctl','restart'] for x in external.call_args_list))
   self.assertEqual(conf.read_text(),NAMED)
 def test_named_candidate_is_validated_before_install(self):
  with tempfile.TemporaryDirectory() as d:
   inst=mod.Installer('A',Path(d)/'state');conf=Path(d)/'named.conf';conf.write_text('original')
   def check(args):
    self.assertEqual(conf.read_text(),'original')
    self.assertEqual(Path(args[-1]).read_text(),'candidate')
   with patch.object(inst,'run',side_effect=check),patch.object(mod.os,'chown'),mod.transaction() as tx:
    inst.install_named_candidate(tx,conf,'candidate',os.getgid())
   self.assertEqual(conf.read_text(),'candidate')
   self.assertTrue(list(Path(d).glob('named.conf.antes-rocky-https-*')))
 def test_mismatched_certificate_key_is_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   inst=mod.Installer('A',Path(d)/'state');cert=Path(d)/'cert';key=Path(d)/'key';cert.touch();key.touch()
   with patch.object(inst,'run',side_effect=['public cert','different public key']):
    with self.assertRaises(mod.Failure):inst.verify_server_pair(cert,key)
 def test_wrappers_do_not_allow_switching_option(self):
  root=Path(__file__).resolve().parents[1]
  for opt in ('a','b'):
   for flag in ('--option','--opt'):
    r=subprocess.run(['bash',str(root/f'instalar-opcao-{opt}.sh'),flag,'B' if opt=='a' else 'A','--plan'],text=True,capture_output=True)
    self.assertEqual(r.returncode,2)
 def test_ca_partial_state_does_not_generate_or_initialize_anything(self):
  for kind in ('missing-key','missing-index','missing-counter','missing-ca'):
   with self.subTest(kind=kind),tempfile.TemporaryDirectory() as d:
    inst=mod.Installer('A',Path(d)/'state');root=Path(d)/'ca';srv=root/'servidor';rev=root/'revogacao';srv.mkdir(parents=True);rev.mkdir()
    if kind=='missing-key':(srv/'apache-com-crl.crt').write_text('existing cert')
    elif kind=='missing-index':(rev/'crlnumber').write_text('1001\n')
    elif kind=='missing-counter':(rev/'index.txt').write_text('existing database')
    else:(srv/'apache.key').write_text('existing key')
    before={str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()}
    with patch.object(inst,'packages'),patch.object(inst,'ca_paths',return_value=root),patch.object(inst,'run') as command,patch.object(mod,'require'):
     with self.assertRaises(mod.Failure):inst.stage3a()
     command.assert_called_once_with(['timedatectl'])
    self.assertEqual(before,{str(p.relative_to(root)):p.read_bytes() for p in root.rglob('*') if p.is_file()})
 def test_mint_dns_only_never_opens_https_or_changes_hosts(self):
  with tempfile.TemporaryDirectory() as d:
   commands=[]
   def execute(args,**kwargs):
    commands.append(args)
    self.assertEqual(args[0],'dig')
    return Mock(returncode=0, stdout=('srv.apachehttps.com.br.' if '-x' in args else '192.168.20.50'), stderr='')
   with patch.object(mint_client.sys.stdin,'isatty',return_value=True),patch.object(mint_client,'input',return_value=d,create=True),patch.object(mint_client,'ask',return_value=True),patch.object(mint_client.shutil,'which',return_value='/usr/bin/dig'),patch.object(mint_client.subprocess,'run',side_effect=execute),patch.object(mint_client.socket,'create_connection',side_effect=AssertionError('DNS-only must not connect to HTTPS')),contextlib.redirect_stdout(io.StringIO()):
    self.assertEqual(mint_client.main(['--option','A','--somente-dns']),0)
   self.assertEqual(len(commands),3)
   report=json.loads(next(Path(d).glob('resultado-mint-*.json')).read_text())
   self.assertTrue(any(x['stage']=='2. Rede e BIND' and x['status']=='OK' for x in report))
 def test_dns_requires_udp_tcp_and_expected_ptr(self):
  command=Mock(side_effect=['192.168.20.50','192.168.20.50','srv.apachehttps.com.br.'])
  with contextlib.redirect_stdout(io.StringIO()):mod.verify_dns(command,CONFIG['ip'],CONFIG['domain'],CONFIG['hostname'])
  self.assertIn('+tcp',command.call_args_list[1].args[0])
  for replies in [['192.168.20.50','', 'srv.apachehttps.com.br.'], ['192.168.20.50','192.168.20.50','wrong.example.'], [';; SERVFAIL']]:
   with self.assertRaises(mod.Failure),contextlib.redirect_stdout(io.StringIO()):
    mod.verify_dns(Mock(side_effect=replies),CONFIG['ip'],CONFIG['domain'],CONFIG['hostname'])
 def test_named_recovers_missing_directory_and_duplicate_scalars(self):
  text=NAMED.replace(' recursion yes;', ' recursion yes;\n recursion yes;\n forwarders { 8.8.8.8; };\n forwarders { 1.1.1.1; };').replace(' dnssec-validation yes;', ' dnssec-validation yes;\n dnssec-validation yes;')
  result=mod.named_config(text,CONFIG,Path('/etc/named/rocky-https-installer.zones'))
  self.assertEqual(result.count('recursion yes;'),1)
  self.assertEqual(result.count('dnssec-validation yes;'),1)
  self.assertEqual(result.count('forwarders {'),1)
  self.assertIn('directory "/var/named";',result)
  self.assertIn('keep.zone',result)
 def test_names_reject_shell_and_invalid_labels(self):
  self.assertEqual(mod.fqdn('WWW.Example.COM.'),'www.example.com')
  for name in ('--x','bad;rm.example','a..example','-a.example','a_.example','example'):
   with self.assertRaises(mod.Failure):mod.fqdn(name)
 def test_named_idempotent_and_preserves_other_config(self):
  include=Path('/etc/named/rocky-https-installer.zones')
  once=mod.named_config(NAMED,CONFIG,include)
  twice=mod.named_config(once,CONFIG,include)
  self.assertEqual(twice.count(str(include)),1)
  self.assertNotIn('file "old.zone"',twice)
  self.assertIn('keep.zone',twice);self.assertIn('dnssec-validation yes',twice)
  self.assertIn('crypto-policies',twice);self.assertIn('192.168.20.50;',twice)
  self.assertEqual(len(mod.blocks(twice,'options')),1)
 def test_rollback_restores_contents_mode_and_removes_new_file(self):
  with tempfile.TemporaryDirectory() as d:
   old=Path(d)/'old';old.write_text('original');old.chmod(0o640);new=Path(d)/'new'
   with self.assertRaises(RuntimeError):
    with mod.transaction() as tx:
     tx.write(old,'changed');tx.write(new,'created');raise RuntimeError('config validation failed')
   self.assertEqual(old.read_text(),'original');self.assertEqual(old.stat().st_mode&0o777,0o640);self.assertFalse(new.exists())
 def test_package_decline_never_calls_install(self):
  with tempfile.TemporaryDirectory() as d:
   inst=mod.Installer('A',Path(d))
   with patch.object(mod.subprocess,'run',return_value=Mock(returncode=1)),patch.object(mod,'ask',return_value=False),patch.object(inst,'run') as command:
    with self.assertRaises(mod.Stop):inst.packages(['httpd'])
    command.assert_not_called()
 def test_package_check_installs_only_missing_after_consent(self):
  with tempfile.TemporaryDirectory() as d:
   inst=mod.Installer('A',Path(d))
   with patch.object(mod.subprocess,'run',side_effect=[Mock(returncode=0),Mock(returncode=1)]),patch.object(mod,'ask',return_value=True),patch.object(inst,'run') as command:
    inst.packages(['openssl','httpd']);command.assert_called_once_with(['dnf','install','-y','httpd'])
 def test_http_a_has_public_crl_exception_b_does_not(self):
  with tempfile.TemporaryDirectory() as d:
   a=mod.Installer('A',Path(d));a.c.update(CONFIG)
   self.assertIn('(?!pki/)',a.http_config(True))
   self.assertIn('application/pkix-crl',a.http_config(True))
   b=mod.Installer('B',Path(d));b.c.update(CONFIG);b.c['option']='B';b.c['domain']='grupo2-rocky-https.duckdns.org'
   self.assertIn('Redirect permanent',b.http_config(True));self.assertNotIn('ServerAlias',b.http_config(True))
 def test_progress_stays_outside_repository_and_has_no_token(self):
  with tempfile.TemporaryDirectory() as d:
   obj=mod.Installer('B',Path(d));obj.c.update(CONFIG);obj.save('Etapa concluída')
   self.assertEqual(obj.statefile.stat().st_mode&0o777,0o600)
   self.assertNotIn('DuckDNS_Token',obj.statefile.read_text())
 def test_plan_does_not_need_root_or_mutate_files(self):
  with patch.object(mod.os,'geteuid',return_value=1000),patch.object(mod,'Installer') as ctor,contextlib.redirect_stdout(io.StringIO()):
   self.assertEqual(mod.main(['--option','A','--plan']),0);ctor.assert_not_called()

class CAIntegration(unittest.TestCase):
 def test_ca_cdp_crl_and_repeat_preserve_state(self):
  class Local(mod.Installer):
   def __init__(self,root):super().__init__('A',root/'state');self.root=root/'ca';self.c.update(CONFIG)
   def packages(self,names):pass
   def ca_paths(self):return self.root
   def run(self,args,capture=False,ok=(0,),env=None):
    args=[str(x) for x in args]
    if args[0]=='timedatectl':return '' if capture else 0
    env=dict(os.environ);env['TEST_CA_PASSWORD']='temporary-functional-fixture'
    if args[:3]==['openssl','req','-x509']:args[2:2]=['-passout','env:TEST_CA_PASSWORD']
    if args[:3]==['openssl','x509','-req']:args[2:2]=['-passin','env:TEST_CA_PASSWORD']
    if args[:2]==['openssl','ca']:args[2:2]=['-passin','env:TEST_CA_PASSWORD']
    r=subprocess.run(args,text=True,capture_output=True,env=env)
    if r.returncode not in ok:raise mod.Failure(r.stdout+r.stderr)
    return r.stdout.strip() if capture else r.returncode
  with tempfile.TemporaryDirectory() as d,patch.object(mod,'require'),patch.object(mod,'ask',return_value=False),contextlib.redirect_stdout(io.StringIO()):
   obj=Local(Path(d));obj.stage3a()
   cert=obj.root/'servidor/apache-com-crl.crt';key=obj.root/'ca.key';index=obj.root/'revogacao/index.txt'
   files=[cert,key,index,obj.root/'servidor/apache.key',obj.root/'servidor/apache.csr',obj.root/'servidor/apache-com-crl.ext',obj.root/'revogacao/crlnumber',obj.root/'revogacao/ca-crl.conf']
   before=[p.read_bytes() for p in files]
   obj.stage3a();self.assertEqual(before,[p.read_bytes() for p in files])
   result=subprocess.run(['openssl','x509','-in',str(cert),'-noout','-ext','crlDistributionPoints'],capture_output=True,text=True,check=True)
   self.assertIn('http://192.168.20.50/pki/grupo2-ca.crl',result.stdout)

if __name__=='__main__':unittest.main(verbosity=2)
