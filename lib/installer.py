#!/usr/bin/env python3
"""Assistente interativo Rocky 9: nenhuma execução remota, nenhum segredo no log."""
import argparse,contextlib,datetime,getpass,grp,hashlib,ipaddress,json,os,re,shlex,shutil,socket,subprocess,sys,tempfile
from pathlib import Path

class Stop(Exception): pass
class Failure(Exception): pass

def ask(question,default=False):
    suffix=' [S/n/parar] ' if default else ' [s/N/parar] '
    while True:
        answer=input(question+suffix).strip().lower()
        if answer in ('parar','sair','p'):raise Stop('Parada solicitada; nenhuma próxima ação será executada.')
        if not answer:return default
        if answer in ('s','sim','y','yes'):return True
        if answer in ('n','nao','não','no'):return False
        print('Responda s ou n.')

def require(question):
    if not ask(question):raise Stop('Operação não autorizada. Nenhuma próxima etapa será executada.')

def fqdn(value):
    value=value.lower().strip().rstrip('.')
    if len(value)>253 or '.' not in value or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x) for x in value.split('.')):
        raise Failure('Nome DNS inválido. Use letras, dígitos e hífen, com pelo menos dois rótulos.')
    return value

def atomic(path,data,mode=0o644):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'.',dir=str(path.parent))
    try:
        os.fchmod(fd,mode)
        with os.fdopen(fd,'w') as f:f.write(data)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

class Transaction:
    """Backups e rollback somente de arquivos; pacotes/serviços não são transacionais."""
    def __init__(self):self.old={};self.backups=[]
    def write(self,path,text,mode=0o644):
        path=Path(path)
        if path not in self.old:
            if path.is_symlink():raise Failure('Recusado sobrescrever link simbólico: '+str(path))
            if path.exists():
                st=path.stat();self.old[path]=(path.read_bytes(),st.st_mode&0o777,st.st_uid,st.st_gid)
                backup=path.with_name(path.name+'.antes-rocky-https-'+datetime.datetime.now().strftime('%Y%m%d%H%M%S%f'))
                shutil.copy2(path,backup);self.backups.append(str(backup))
                print('Backup:',backup)
            else:self.old[path]=None
        atomic(path,text,mode)
    def rollback(self):
        for path,old in reversed(list(self.old.items())):
            if old is None:path.unlink(missing_ok=True)
            else:
                atomic(path,old[0].decode(),old[1]);os.chown(path,old[2],old[3])

@contextlib.contextmanager
def transaction():
    tx=Transaction()
    try:yield tx
    except BaseException:
        tx.rollback();print('Arquivos desta operação restaurados. Pacotes e ações externas não são revertidos automaticamente.')
        raise

def blocks(text,word):
    """Localiza blocos BIND ignorando comentários, strings e chaves internas."""
    masked=list(text);i=0;quote=False
    while i<len(text):
        if text.startswith('//',i) or text[i]=='#':
            j=text.find('\n',i);j=len(text) if j<0 else j
            for k in range(i,j):masked[k]=' '
            i=j;continue
        if text.startswith('/*',i):
            j=text.find('*/',i+2)
            if j<0:raise Failure('Comentário BIND não terminado.')
            for k in range(i,j+2):masked[k]=' '
            i=j+2;continue
        if text[i]=='"':
            j=i+1
            while j<len(text):
                if text[j]=='\\':j+=2;continue
                if text[j]=='"':break
                j+=1
            for k in range(i+1,min(j,len(text))):masked[k]=' '
            i=j+1;continue
        i+=1
    mask=''.join(masked);result=[]
    for match in re.finditer(r'\b'+re.escape(word)+r'\b[^{};]*\{',mask):
        depth=1;j=match.end()
        while j<len(mask) and depth:
            depth+=(mask[j]=='{')-(mask[j]=='}');j+=1
        if depth:raise Failure('Chaves BIND desbalanceadas.')
        end=j
        while end<len(mask) and mask[end].isspace():end+=1
        if end<len(mask) and mask[end]==';':end+=1
        result.append((match.start(),match.end()-1,j-1,end))
    return result

def named_config(text,c,include):
    opts=blocks(text,'options')
    if len(opts)!=1:raise Failure('É necessário exatamente um bloco options no named.conf.')
    start,opening,closing,end=opts[0];body=text[opening+1:closing]
    directives={
      'directory':'directory "/var/named";',
      'listen-on':f'listen-on port 53 {{ 127.0.0.1; {c["ip"]}; }};',
      'listen-on-v6':'listen-on-v6 port 53 { ::1; };',
      'allow-query':f'allow-query {{ 127.0.0.1; ::1; {c["network"]}; }};',
      'allow-recursion':f'allow-recursion {{ 127.0.0.1; ::1; {c["network"]}; }};',
      'allow-query-cache':f'allow-query-cache {{ 127.0.0.1; ::1; {c["network"]}; }};',
      'forwarders':'forwarders { 8.8.8.8; 1.1.1.1; };'}
    for name,line in directives.items():
        if name=='directory':
            body=re.sub(r'(?m)^[ \t]*directory\s+"[^"\n]+"\s*;', '', body)
            body+='\n        '+line+'\n'
            continue
        pattern=r'(?m)^[ \t]*'+re.escape(name)+r'(?:\s+port\s+53)?\s*\{[^{}]*\}\s*;'
        body=re.sub(pattern,'',body)
        body+='\n        '+line+'\n'
    for name,value in [('recursion','yes'),('dnssec-validation','yes')]:
        body=re.sub(r'(?m)^[ \t]*'+name+r'\s+[^;]+;', '', body)
        body+='\n        '+name+' '+value+';\n'
    text=text[:opening+1]+body+text[closing:]
    desired={c['internal_zone'],c['reverse']}
    if c['option']=='B':desired.add(c['domain'])
    for st,op,cl,en in reversed(blocks(text,'zone')):
        found=re.search(r'zone\s+"([^"]+)"',text[st:op])
        if found and found.group(1) in desired:text=text[:st]+text[en:]
    text=re.sub(r'(?m)^\s*include\s+"'+re.escape(str(include))+r'"\s*;\s*$', '',text)
    return text.rstrip()+f'\n\ninclude "{include}";\n'

def verify_dns(run,server,domain,hostname):
    """dig pode sair com código zero mesmo em resposta DNS de erro: confira os dados."""
    for extra in ([],['+tcp']):
        out=run(['dig','@'+server,domain,'A','+short','+time=2','+tries=1']+extra,capture=True);print(out)
        if server not in out.splitlines():raise Failure('DNS UDP/TCP não retornou o IP esperado.')
    ptr=run(['dig','@'+server,'-x',server,'+short','+time=2','+tries=1'],capture=True);print(ptr)
    if hostname.rstrip('.')+'.' not in ptr.splitlines():raise Failure('PTR não retornou o hostname esperado.')

def hosts_config(text,address,hostname):
    """Atualiza apenas os nomes do servidor; conserva outros aliases e comentários."""
    managed={hostname,hostname.split('.')[0]}
    if hostname=='srv.apachehttps.com.br':managed.add('srv.apachehtpps.com.br')
    lines=[]
    for line in text.splitlines():
        body,sep,comment=line.partition('#');parts=body.split()
        if len(parts)>1 and managed.intersection(parts[1:]):
            aliases=[x for x in parts[1:] if x not in managed]
            if aliases:lines.append(parts[0]+' '+' '.join(aliases)+(' #'+comment if sep else ''))
            elif sep:lines.append('#'+comment)
        else:lines.append(line)
    return '\n'.join(lines)+'\n'+address+' '+hostname+' '+hostname.split('.')[0]+'\n'

def verify_http_headers(output,redirect=False,crl=False):
    statuses=re.findall(r'HTTP/\S+\s+(\d{3})',output)
    expected=['301','200'] if redirect else ['200']
    if statuses!=expected:raise Failure('Resposta HTTP inesperada; esperado '+' -> '.join(expected)+'.')
    if crl and not re.search(r'(?im)^content-type:\s*application/pkix-crl(?:\s*;[^\r\n]*)?\s*$',output):
        raise Failure('Endpoint CRL não retornou application/pkix-crl; confira o arquivo publicado e AddType.')

class Installer:
    def __init__(self,option,state_dir=Path('/var/lib/rocky-https-installer')):
        self.option=option;self.base=state_dir;self.base.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.statefile=self.base/(option+'.json')
        self.state=json.loads(self.statefile.read_text()) if self.statefile.exists() else {'config':{},'done':[],'events':[]}
        self.c=self.state['config'];self.c['option']=option
    def save(self,event):
        self.state['events'].append({'time':datetime.datetime.now().isoformat(),'event':event})
        atomic(self.statefile,json.dumps(self.state,ensure_ascii=False,indent=2)+'\n',0o600)
    def run(self,args,capture=False,ok=(0,),env=None):
        print('+',shlex.join([str(x) for x in args]))
        r=subprocess.run([str(x) for x in args],text=True,capture_output=capture,env=env)
        if r.returncode not in ok:
            if capture:print(r.stdout or '',r.stderr or '')
            raise Failure('Comando falhou (código %s): %s'%(r.returncode,shlex.join([str(x) for x in args])))
        return r.stdout.strip() if capture else r.returncode
    def packages(self,names):
        missing=[n for n in names if subprocess.run(['rpm','-q',n],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode]
        if missing:
            print('Pacotes ausentes:',', '.join(missing))
            require('Instalar esses pacotes usando dnf?')
            self.run(['dnf','install','-y']+missing)
        else:print('Pacotes necessários já instalados.')
    def configure(self):
        if self.c.get('domain'):
            print('Configuração salva:',json.dumps(self.c,ensure_ascii=False,indent=2))
            require('Usar esta configuração e retomar? Para outra rede/domínio, use uma VM/estado separado.')
            return
        def field(label,default):return input(f'{label} [{default}]: ').strip() or default
        address=ipaddress.IPv4Interface(field('IP Host-Only / prefixo','192.168.20.50/24'))
        if address.network.prefixlen!=24 or address.ip in (address.network.network_address,address.network.broadcast_address):raise Failure('Este roteiro implementa rede IPv4 /24; escolha um endereço de host válido.')
        host=fqdn(field('Hostname do servidor','srv.apachehttps.com.br'))
        internal=host.split('.',1)[1]
        domain=fqdn(field('Nome do site','www.apachehttps.com.br' if self.option=='A' else 'grupo2-rocky-https.duckdns.org'))
        if self.option=='A' and not domain.endswith('.'+internal):raise Failure('Na opção A, o site deve estar sob a zona do hostname: '+internal)
        if self.option=='B' and not re.fullmatch(r'[a-z0-9-]+\.duckdns\.org',domain):raise Failure('O plugin implementado é DuckDNS. Informe seu subdomínio já registrado, sem www adicional.')
        self.c.update(ip=str(address.ip),network=str(address.network),prefix=24,hostname=host,internal_zone=internal,domain=domain,
          reverse='.'.join(str(address.network.network_address).split('.')[:3][::-1])+'.in-addr.arpa',
          nat=field('Interface NAT','enp0s3'),hostonly=field('Interface Host-Only','enp0s8'),
          zone=field('Zona firewalld','public'))
        for key in ('nat','hostonly','zone'):
            if not re.fullmatch(r'[A-Za-z0-9_.:-]+',self.c[key]):raise Failure('Nome de interface/zona inválido.')
        print(json.dumps(self.c,ensure_ascii=False,indent=2));require('Salvar esses parâmetros?');self.save('Parâmetros confirmados')
    def stage1(self):
        print(Path('/etc/os-release').read_text())
        self.packages(['epel-release','openssl','curl','bind-utils','firewalld','chrony','python3'])
        if ask('Executar dnf update -y agora? Pode instalar novo kernel; reinício será manual.'):
            self.run(['dnf','update','-y'])
        require('Habilitar firewalld e chronyd, preservando SELinux?')
        self.run(['systemctl','enable','--now','firewalld','chronyd'])
        self.run(['timedatectl']);self.run(['getenforce'])
        print('Se o relógio não estiver sincronizado, corrija chronyd antes da etapa 3. Não desative SELinux.')
    def profile(self,device):
        p=self.run(['nmcli','-g','GENERAL.CONNECTION','device','show',device],capture=True)
        if not p or p=='--':raise Failure('Sem perfil ativo em '+device+'. Configure-o no NetworkManager e retome.')
        return p
    def stage2(self):
        c=self.c;self.run(['ip','a']);self.run(['ip','route']);self.run(['nmcli','-f','NAME,DEVICE,TYPE','connection','show'])
        print('Pré-requisito no VirtualBox: adaptador 1 NAT e adaptador 2 Host-Only. Hospedeiro na mesma rede /24, DHCP sem conflito com o IP fixo. Mantenha outros servidores com esse IP desligados.')
        require('Os dois adaptadores e a rede Host-Only já estão preparados no VirtualBox?')
        nat=self.profile(c['nat']);host=self.profile(c['hostonly'])
        print('Aplicação pode interromper SSH. Prefira a console do VirtualBox. Perfis:',nat,host)
        require('Aplicar IP manual, hostname e zona de firewall?')
        if input('Digite APLICAR_REDE para prosseguir: ').strip()!='APLICAR_REDE':raise Stop('Rede não alterada.')
        self.run(['nmcli','connection','modify',nat,'ipv4.method','auto','ipv4.never-default','no','connection.autoconnect','yes'])
        self.run(['nmcli','connection','modify',host,'ipv4.method','manual','ipv4.addresses',c['ip']+'/24','ipv4.gateway','','ipv4.dns','','ipv4.never-default','yes','connection.autoconnect','yes','connection.zone',c['zone']])
        self.run(['hostnamectl','set-hostname',c['hostname']])
        with transaction() as tx:
            p=Path('/etc/hosts');tx.write(p,hosts_config(p.read_text(),c['ip'],c['hostname']))
            self.run(['restorecon',p])
        self.run(['nmcli','connection','up',host]);self.run(['ip','route'])
        print('O NAT conserva a rota padrão. Não foi configurado gateway no Host-Only.')
    def ca_paths(self):return Path('/root/ca-grupo2')
    def verify_cert(self,cert,ca=None,intermediate=None,crl=None):
        args=['openssl','verify','-CAfile',str(ca or '/etc/pki/tls/certs/ca-bundle.crt')]
        if intermediate:args+=['-untrusted',str(intermediate)]
        if crl:args+=['-CRLfile',str(crl),'-crl_check']
        args+=['-purpose','sslserver','-verify_hostname',self.c['domain'],str(cert)];self.run(args)
    def verify_server_pair(self,cert,key):
        if not Path(cert).is_file() or not Path(key).is_file():raise Failure('Par certificado/chave incompleto. Restaure os arquivos existentes; não gerar uma chave por cima.')
        public_cert=self.run(['openssl','x509','-in',cert,'-noout','-pubkey'],capture=True)
        public_key=self.run(['openssl','pkey','-in',key,'-pubout'],capture=True)
        if public_cert!=public_key:raise Failure('Chave não corresponde ao certificado. Restaure o par correto antes de implantar; arquivos não copiados.')
    def register(self,cert):
        root=self.ca_paths();serial=self.run(['openssl','x509','-in',cert,'-noout','-serial'],capture=True).split('=',1)[1]
        index=root/'revogacao/index.txt'
        if not any(len(x.split('\t'))>3 and x.split('\t')[3].upper()==serial.upper() for x in index.read_text().splitlines()):
            self.run(['openssl','ca','-config',root/'revogacao/ca-crl.conf','-valid',cert])
        else:print('Serial já registrado no banco da CA.')
    def stage3a(self):
        self.packages(['openssl']);c=self.c;root=self.ca_paths();srv=root/'servidor';rev=root/'revogacao'
        self.run(['timedatectl']);require('Relógio correto? Preparar CA e certificado com senha da CA solicitada pelo OpenSSL?')
        cert=srv/'apache-com-crl.crt'
        if cert.exists() and not (srv/'apache.key').exists():raise Failure('Certificado existente sem chave do servidor. Restaure a chave; não foi gerada outra.')
        revstate=[rev/'index.txt',rev/'crlnumber',rev/'grupo2-ca.crl.pem']
        if any(p.exists() for p in revstate) and not all(p.exists() for p in revstate[:2]):
            raise Failure('Estado de revogação parcial: restaure index.txt e crlnumber de backup; não inicializar banco vazio.')
        if any(p.exists() for p in [cert,srv/'apache.key',srv/'apache.crt']+revstate) and not (root/'ca.crt').exists():
            raise Failure('Há arquivos do servidor/revogação sem a CA correspondente. Restaure a CA original antes de continuar.')
        for p in (root,srv,rev):p.mkdir(parents=True,exist_ok=True,mode=0o700);p.chmod(0o700)
        if (root/'ca.key').exists() != (root/'ca.crt').exists():raise Failure('CA incompleta. Restaure os arquivos; não gerar por cima de estado parcial.')
        if not (root/'ca.key').exists():
            require('Criar NOVA CA raiz privada? Guarde a senha que será solicitada.')
            self.run(['openssl','req','-x509','-newkey','rsa:3072','-sha256','-days','3650','-keyout',root/'ca.key','-out',root/'ca.crt','-subj','/C=BR/O=Grupo 2/OU=Laboratorio/CN=Grupo 2 CA Interna','-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash'])
        else:
            print('CA existente será preservada.');self.run(['openssl','x509','-in',root/'ca.crt','-noout','-subject','-dates'])
        if cert.exists():
            try:self.verify_cert(cert,root/'ca.crt')
            except Failure:raise Failure('Certificado existente inválido para esta configuração. Preserve a CA e faça renovação planejada; não sobrescrito.')
            print('Certificado válido existente reutilizado.')
        else:
            if not (srv/'apache.key').exists():self.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:3072','-out',srv/'apache.key'])
            (srv/'apache.key').chmod(0o600)
            san=f'DNS:{c["domain"]},DNS:{c["hostname"]},IP:{c["ip"]}'
            self.run(['openssl','req','-new','-sha256','-key',srv/'apache.key','-out',srv/'apache.csr','-subj','/C=BR/O=Grupo 2/OU=Laboratorio/CN='+c['domain'],'-addext','subjectAltName='+san])
            ext='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName='+san+'\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\ncrlDistributionPoints=URI:http://'+c['ip']+'/pki/grupo2-ca.crl\n'
            with transaction() as tx:tx.write(srv/'apache-com-crl.ext',ext,0o600)
            self.run(['openssl','x509','-req','-in',srv/'apache.csr','-CA',root/'ca.crt','-CAkey',root/'ca.key','-CAcreateserial','-days','365','-sha256','-extfile',srv/'apache-com-crl.ext','-out',cert])
        details=self.run(['openssl','x509','-in',cert,'-noout','-ext','subjectAltName,crlDistributionPoints'],capture=True)
        expected_cdp='http://'+c['ip']+'/pki/grupo2-ca.crl'
        if expected_cdp not in details or c['hostname'] not in details or c['ip'] not in details:
            raise Failure('Certificado existente não tem SAN/CDP esperados. Emita um arquivo novo de forma planejada; não foi sobrescrito.')
        self.verify_server_pair(cert,srv/'apache.key')
        cfg=f'''[ ca ]
default_ca = CA_local
[ CA_local ]
database = {rev}/index.txt
new_certs_dir = {rev}
certificate = {root}/ca.crt
private_key = {root}/ca.key
default_md = sha256
default_crl_days = 30
crlnumber = {rev}/crlnumber
crl_extensions = crl_ext
unique_subject = no
[ crl_ext ]
authorityKeyIdentifier = keyid:always
'''
        if not (rev/'index.txt').exists():atomic(rev/'index.txt','',0o600)
        if not (rev/'crlnumber').exists():atomic(rev/'crlnumber','1000\n',0o600)
        if not (rev/'ca-crl.conf').exists():atomic(rev/'ca-crl.conf',cfg,0o600)
        self.register(cert)
        if not (rev/'grupo2-ca.crl.pem').exists() or ask('Gerar CRL atualizada agora (exige senha da CA)?'):
            self.run(['openssl','ca','-config',rev/'ca-crl.conf','-gencrl','-out',rev/'grupo2-ca.crl.pem'])
        self.run(['openssl','crl','-in',rev/'grupo2-ca.crl.pem','-noout','-verify','-CAfile',root/'ca.crt'])
        self.verify_cert(cert,root/'ca.crt',crl=rev/'grupo2-ca.crl.pem')
        self.run(['openssl','crl','-in',rev/'grupo2-ca.crl.pem','-noout','-lastupdate','-nextupdate'])
        print('CA e certificado preparados. A CRL será publicada na etapa 7. Nunca distribua ca.key. Recriar index.txt/crlnumber é proibido numa CA em uso.')
    def acme(self,args,env=None,ok=(0,)):
        if Path.home()!=Path('/root'):raise Failure('acme.sh requer sessão root com diretório pessoal /root. Saia e entre usando sudo -i.')
        return self.run(['/root/.acme.sh/acme.sh']+args,env=env,ok=ok)
    def stage3b(self):
        self.packages(['git','curl','openssl','cronie']);c=self.c
        print('Pré-requisito: https://www.duckdns.org/ > entrar/criar conta > registrar '+c['domain']+'. O nome precisa ser seu. Obtenha o token; se exposto, menu ao lado do email > recreate token. Não abrir portas no roteador: usaremos TXT DNS-01 público.')
        require('A conta, o subdomínio e o token válido estão disponíveis?')
        self.run(['timedatectl'])
        email=input('Email de contato ACME (não é senha): ').strip()
        if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email):raise Failure('Email inválido.')
        acme=Path('/root/.acme.sh/acme.sh');source=Path('/root/acme.sh-src')
        if not acme.exists():
            require('Baixar acme.sh do repositório oficial e instalar cron de root?')
            if not source.exists():self.run(['git','clone','--depth','1','https://github.com/acmesh-official/acme.sh.git',source])
            else:
                remote=self.run(['git','-C',source,'remote','get-url','origin'],capture=True)
                if remote not in ('https://github.com/acmesh-official/acme.sh.git','https://github.com/acmesh-official/acme.sh'):raise Failure('Diretório acme existente tem origem diferente. Inspecione manualmente.')
            self.run(['git','-C',source,'rev-parse','HEAD'])
            require('Executar o instalador do cliente oficial baixado?')
            old=Path.cwd()
            try:
                os.chdir(source);self.run([str(source/'acme.sh'),'--install','--home','/root/.acme.sh','--accountemail',email])
            finally:os.chdir(old)
        self.run(['systemctl','enable','--now','crond']);self.acme(['--set-default-ca','--server','letsencrypt'])
        token=getpass.getpass('Token DuckDNS (entrada oculta; não será registrado no estado): ').strip()
        if not re.fullmatch(r'[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}',token):raise Failure('Formato de token inesperado. Copie somente o UUID do painel.')
        env=dict(os.environ);env['DuckDNS_Token']=token
        certdir=Path('/root/.acme.sh')/c['domain'];cert=certdir/(c['domain']+'.cer')
        try:
            if ask('Executar ensaio staging isolado (recomendado, não instala certificado no site)?',True):
                staging=Path('/root/.acme.sh-staging');staging.mkdir(mode=0o700,exist_ok=True)
                self.acme(['--config-home',str(staging),'--accountemail',email,'--issue','--server','https://acme-staging-v02.api.letsencrypt.org/directory','--dns','dns_duckdns','-d',c['domain'],'--keylength','3072','--dnssleep','120'],env,ok=(0,2))
                staged=staging/c['domain']/(c['domain']+'.cer')
                if not staged.exists():raise Failure('Staging não gerou certificado. Produção não será iniciada.')
                print('Staging isolado. Não importar sua raiz no Windows.')
            reusable=False
            if cert.exists():
                issuer=self.run(['openssl','x509','-in',cert,'-noout','-issuer'],capture=True)
                reusable='STAGING' not in issuer.upper() and subprocess.run(['openssl','x509','-in',cert,'-noout','-checkend','604800'],stdout=subprocess.DEVNULL).returncode==0
            if not reusable:
                require('Emitir certificado de PRODUÇÃO na Let\'s Encrypt para o nome público?')
                self.acme(['--accountemail',email,'--issue','--server','letsencrypt','--dns','dns_duckdns','-d',c['domain'],'--keylength','3072','--dnssleep','120'],env,ok=(0,2))
            else:
                print('Certificado público ainda válido reutilizado; atualizando credencial salva para futuras renovações.')
                # API credentials are intentionally not put in arguments or progress files.
                account=Path('/root/.acme.sh/account.conf')
                text=account.read_text() if account.exists() else ''
                text=re.sub(r"(?m)^(?:SAVED_)?DuckDNS_Token=.*\n?",'',text)
                atomic(account,text.rstrip()+"\nSAVED_DuckDNS_Token='"+token+"'\n",0o600)
            if not cert.exists():raise Failure('Certificado de produção ausente.')
            issuer=self.run(['openssl','x509','-in',cert,'-noout','-issuer'],capture=True)
            if 'STAGING' in issuer.upper():raise Failure('Certificado de staging detectado no destino de produção; não implantar.')
            self.verify_cert(cert,intermediate=certdir/'ca.cer')
            self.run(['openssl','x509','-in',cert,'-noout','-subject','-issuer','-dates','-ext','subjectAltName,crlDistributionPoints'])
        finally:
            env.pop('DuckDNS_Token',None);token=''
            for path in ('/root/.acme.sh/account.conf','/root/.acme.sh-staging/account.conf'):
                if Path(path).exists():Path(path).chmod(0o600)
        print('Credencial salva pelo cliente ACME em configuração privada. Cron não prova renovação real; hook será configurado na etapa 7.')
    def stage3(self):
        return self.stage3a() if self.option=='A' else self.stage3b()
    def zone_text(self,kind,serial):
        c=self.c;soa=f'@ IN SOA {c["hostname"]}. admin.{c["internal_zone"]}. (\n {serial} 3600 1800 604800 300 )\n@ IN NS {c["hostname"]}.\n'
        if kind=='reverse':records=c['ip'].split('.')[-1]+' IN PTR '+c['hostname']+'.\n'
        elif kind=='public':records='@ IN A '+c['ip']+'\n'
        else:
            hostlabel=c['hostname'].split('.')[0];records=f'@ IN A {c["ip"]}\n{hostlabel} IN A {c["ip"]}\n'
            if c['domain'].endswith('.'+c['internal_zone']):
                label=c['domain'][:-len(c['internal_zone'])-1]
                if label!=hostlabel:records+=label+' IN CNAME '+c['hostname']+'.\n'
        return '$TTL 300\n'+soa+records
    def firewall(self,service):
        c=self.c;rule=f'rule family="ipv4" source address="{c["network"]}" service name="{service}" accept'
        for permanent in (False,True):
            prefix=['firewall-cmd']+(['--permanent'] if permanent else [])+['--zone='+c['zone']]
            self.run(prefix+['--add-rich-rule='+rule])
            query=subprocess.run(prefix+['--query-service='+service],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if query.returncode==0:
                require(f'{service} está liberado em geral ({"permanente" if permanent else "atual"}). Remover a liberação geral e manter a regra da rede?')
                self.run(prefix+['--remove-service='+service])
    def install_named_candidate(self,tx,conf,text,gid):
        fd,name=tempfile.mkstemp(prefix='.named-candidato-',dir=str(conf.parent))
        candidate=Path(name)
        try:
            with os.fdopen(fd,'w') as stream:stream.write(text)
            self.run(['named-checkconf','-z',candidate])
            tx.write(conf,text,0o640);os.chown(conf,0,gid)
        finally:candidate.unlink(missing_ok=True)
    def stage4(self):
        self.packages(['bind','bind-utils','firewalld']);c=self.c
        conf=Path('/etc/named.conf');include=Path('/etc/named/rocky-https-installer.zones')
        if not conf.exists():raise Failure('named.conf não encontrado após instalação; restaure a configuração do pacote.')
        text=conf.read_text();wanted={c['internal_zone'],c['reverse']}
        if self.option=='B':wanted.add(c['domain'])
        # Avoid duplicate zones declared in administrator-owned include files.
        def external(path,seen):
            path=Path(path)
            if path in seen or path==include or not path.exists():return
            seen.add(path);data=path.read_text(errors='replace')
            if path!=conf:
                for match in re.finditer(r'(?m)^\s*zone\s+"([^"]+)"',data):
                    if match.group(1) in wanted:raise Failure('Zona já declarada em include externo: '+str(path)+'. Faça migração explícita antes de retomar.')
            for match in re.finditer(r'(?m)^\s*include\s+"([^"]+)"\s*;',data):external(Path(match.group(1)),seen)
        external(conf,set())
        require('Migrar zonas gerenciadas inline para include próprio, com backups, e restringir escuta/recursão à rede?')
        zones=[(c['internal_zone'],'internal'),(c['reverse'],'reverse')]
        if self.option=='B':zones.append((c['domain'],'public'))
        restart_attempted=False
        try:
            with transaction() as tx:
                declarations=[]
                for name,kind in zones:
                    file=Path('/var/named')/('rocky-https-'+kind+'.zone')
                    serial=int(datetime.datetime.now().strftime('%Y%m%d'))*100+1
                    if file.exists():
                        old=re.search(r'\(\s*(\d+)',file.read_text())
                        if old:serial=max(serial,int(old.group(1))+1)
                    tx.write(file,self.zone_text(kind,serial),0o640);os.chown(file,0,grp.getgrnam('named').gr_gid)
                    self.run(['restorecon',file]);self.run(['named-checkzone',name,file])
                    declarations.append(f'zone "{name}" IN {{ type master; file "{file.name}"; allow-update {{ none; }}; }};')
                include.parent.mkdir(mode=0o755,exist_ok=True);include.parent.chmod(0o755)
                tx.write(include,'\n'.join(declarations)+'\n',0o644)
                self.install_named_candidate(tx,conf,named_config(text,c,include),grp.getgrnam('named').gr_gid)
                self.run(['restorecon',conf,include]);self.run(['named-checkconf','-z']);self.run(['systemctl','enable','named'])
                restart_attempted=True
                self.run(['systemctl','restart','named'])
        except BaseException:
            subprocess.run(['restorecon',str(conf)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if restart_attempted:subprocess.run(['systemctl','restart','named'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            raise
        self.firewall('dns')
        verify_dns(self.run,c['ip'],c['domain'],c['hostname'])
        nat=self.profile(c['nat'])
        if ask('Usar BIND local (127.0.0.1) como DNS IPv4 do perfil NAT? Reativação pode interromper SSH.'):
            self.run(['nmcli','connection','modify',nat,'ipv4.ignore-auto-dns','yes','ipv4.dns','127.0.0.1']);self.run(['nmcli','connection','up',nat])
        print('Windows/Mint usarão o domínio pela política local ou hosts; o DNS público da opção B não foi alterado.')
    def page(self):
        c=self.c
        return f'''<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Grupo 2 - HTTPS {self.option}</title></head>
<body><h1>Grupo 2 - Apache com HTTPS no Rocky Linux</h1>
<p>Opção {self.option}: {"CA interna" if self.option=="A" else "CA pública Let's Encrypt"}.</p>
<p>Site: {c['domain']}</p><p>Servidor na rede Host-Only: {c['ip']}</p></body></html>
'''
    def page_install(self):
        p=Path('/var/www/html/index.html')
        if p.exists() and p.read_text(errors='replace')!=self.page():require('Já existe index.html. Salvar backup e substituir pela página do grupo?')
        with transaction() as tx:tx.write(p,self.page())
        self.run(['restorecon',p])
    def stage5(self):
        self.packages(['httpd','curl']);self.page_install();self.run(['apachectl','configtest']);self.run(['systemctl','enable','--now','httpd']);self.firewall('http')
        for host in ('127.0.0.1',self.c['ip']):
            output=self.run(['curl','--noproxy','*','--fail','--show-error','--connect-timeout','8','--max-time','30','-I','http://'+host+'/'],capture=True);print(output)
            verify_http_headers(output)
    def http_config(self,redirect=False):
        c=self.c;alias='\n    ServerAlias '+c['hostname'] if self.option=='A' else ''
        inner='    DocumentRoot /var/www/html\n    <Directory /var/www/html>\n        Options -Indexes\n        AllowOverride None\n        Require all granted\n    </Directory>'
        if redirect and self.option=='B':inner='    Redirect permanent / https://'+c['domain']+'/'
        elif redirect:
            inner=f'''    DocumentRoot /var/www/html
    RedirectMatch permanent "^/(?!pki/)(.*)$" "https://{c['domain']}/$1"
    <Directory /var/www/html/pki>
        Options -Indexes
        AllowOverride None
        Require all granted
        AddType application/pkix-crl .crl
    </Directory>'''
        return f'<VirtualHost *:80>\n    ServerName {c["domain"]}{alias}\n{inner}\n    ErrorLog /var/log/httpd/grupo2-error.log\n    CustomLog /var/log/httpd/grupo2-access.log combined\n</VirtualHost>\n'
    def conflict_http(self,tx):
        for p in Path('/etc/httpd/conf.d').glob('*.conf'):
            if p.name in ('rocky-https-http.conf','ssl.conf'):continue
            txt=p.read_text(errors='replace')
            if re.search(r'<VirtualHost\s+[^>]*:80>',txt) and re.search(r'(?m)^\s*ServerName\s+'+re.escape(self.c['domain'])+r'\s*$',txt):
                require('VirtualHost duplicado em '+str(p)+'. Fazer backup e desativar só esse arquivo?')
                if re.search(r'<VirtualHost\s+[^>]*:443>',txt):raise Failure('Arquivo conflitante mistura HTTP e HTTPS; separe manualmente antes de continuar.')
                tx.write(p,'# Desativado após confirmação. Conteúdo anterior em backup .antes-rocky-https-*\n')
    def stage6(self):
        self.packages(['httpd','curl'])
        try:
            with transaction() as tx:
                self.conflict_http(tx);p=Path('/etc/httpd/conf.d/rocky-https-http.conf');tx.write(p,self.http_config());self.run(['restorecon',p]);self.run(['apachectl','configtest']);self.run(['systemctl','reload','httpd'])
        except BaseException:
            subprocess.run(['systemctl','reload','httpd'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);raise
        self.run(['httpd','-S']);self.run(['curl','--noproxy','*','--fail','--resolve',self.c['domain']+':80:'+self.c['ip'],'-I','http://'+self.c['domain']+'/'])
    def stage7(self):
        self.packages(['httpd','mod_ssl','openssl','curl']);c=self.c
        if self.option=='A':
            root=self.ca_paths();cert=root/'servidor/apache-com-crl.crt';key=root/'servidor/apache.key';crl=root/'revogacao/grupo2-ca.crl.pem'
            if not all(p.exists() for p in (cert,key,crl)):raise Failure('Certificado, chave ou CRL ausentes. Conclua etapa 3.')
            self.verify_cert(cert,root/'ca.crt',crl=crl)
            self.verify_server_pair(cert,key)
            self.run(['install','-o','root','-g','root','-m','644',cert,'/etc/pki/tls/certs/grupo2-apache.crt'])
            self.run(['install','-o','root','-g','root','-m','600',key,'/etc/pki/tls/private/grupo2-apache.key'])
            self.run(['install','-o','root','-g','root','-m','644',root/'ca.crt','/etc/pki/tls/certs/grupo2-ca.crt'])
            self.run(['install','-d','-m','755','/var/www/html/pki'])
            self.run(['openssl','crl','-in',crl,'-outform','DER','-out','/var/www/html/pki/grupo2-ca.crl'])
            Path('/var/www/html/pki/grupo2-ca.crl').chmod(0o644)
            self.run(['restorecon','-Rv','/var/www/html/pki'])
            certdest='/etc/pki/tls/certs/grupo2-apache.crt';keydest='/etc/pki/tls/private/grupo2-apache.key'
            self.run(['restorecon',certdest,keydest,'/etc/pki/tls/certs/grupo2-ca.crt'])
        else:
            cd=Path('/root/.acme.sh')/c['domain'];self.verify_cert(cd/(c['domain']+'.cer'),intermediate=cd/'ca.cer')
            self.verify_server_pair(cd/(c['domain']+'.cer'),cd/(c['domain']+'.key'))
            certdest='/etc/pki/tls/certs/grupo2-publico-fullchain.pem';keydest='/etc/pki/tls/private/grupo2-publico.key'
            self.acme(['--install-cert','-d',c['domain'],'--key-file',keydest,'--fullchain-file',certdest])
            Path(keydest).chmod(0o600);Path(certdest).chmod(0o644);self.run(['restorecon',keydest,certdest])
        ssl=Path('/etc/httpd/conf.d/ssl.conf');text=ssl.read_text()
        matches=list(re.finditer(r'<VirtualHost\s+(?:_default_|\*):443>.*?</VirtualHost>',text,re.S))
        if len(matches)!=1:raise Failure('ssl.conf não contém exatamente um VirtualHost padrão 443. Inspecione manualmente, sem duplicar Listen 443.')
        match=matches[0];body=match.group(0)
        updates={'SSLCertificateFile':certdest,'SSLCertificateKeyFile':keydest,'ServerName':c['domain'],'DocumentRoot':'/var/www/html'}
        for directive,value in updates.items():
            body,n=re.subn(r'(?m)^[ \t]*'+directive+r'\s+[^\n]+$',directive+' '+value,body)
            if not n:body=body.replace('\n','\n'+directive+' '+value+'\n',1)
        body=re.sub(r'(?m)^[ \t]*ServerAlias\s+[^\n]+\n?','',body)
        if self.option=='A':body=body.replace('\n','\nServerAlias '+c['hostname']+'\n',1)
        try:
            with transaction() as tx:
                tx.write(ssl,text[:match.start()]+body+text[match.end():])
                self.conflict_http(tx);http=Path('/etc/httpd/conf.d/rocky-https-http.conf');tx.write(http,self.http_config(True))
                self.run(['restorecon',ssl,http]);self.run(['apachectl','configtest']);self.run(['systemctl','enable','httpd']);self.run(['systemctl','restart','httpd'])
        except BaseException:
            subprocess.run(['systemctl','restart','httpd'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);raise
        self.firewall('https');self.firewall('http')
        if self.option=='B':
            self.acme(['--install-cert','-d',c['domain'],'--key-file',keydest,'--fullchain-file',certdest,'--reloadcmd','/usr/sbin/httpd -t && /usr/bin/systemctl reload httpd'])
            self.run(['systemctl','enable','--now','crond'])
        self.run(['httpd','-S']);self.local_tests()
        if self.option=='A':
            print('CA pública para o cliente: /etc/pki/tls/certs/grupo2-ca.crt')
            self.run(['sha256sum','/etc/pki/tls/certs/grupo2-ca.crt'])
            self.run(['openssl','crl','-in',self.ca_paths()/'revogacao/grupo2-ca.crl.pem','-noout','-nextupdate'])
            print('Agende atualização MANUAL da CRL antes de nextUpdate. A chave da CA continua com senha; não existe renovação automática de CRL neste assistente.')
        else:print('Cron e hook configurados. Renovação real futura exige VM ligada, internet e token válido; não foi simulada em produção.')
    def local_tests(self):
        c=self.c;base=['curl','--noproxy','*','--fail','--show-error','--connect-timeout','8','--max-time','30']
        if self.option=='A':base+=['--cacert','/etc/pki/tls/certs/grupo2-ca.crt']
        for scheme,port,flags in [('https',443,'-I'),('http',80,'-IL')]:
            args=base+['--resolve',f'{c["domain"]}:80:{c["ip"]}','--resolve',f'{c["domain"]}:443:{c["ip"]}',flags,f'{scheme}://{c["domain"]}/']
            output=self.run(args,capture=True);print(output)
            verify_http_headers(output,redirect=scheme=='http')
        if self.option=='A':
            output=self.run(['curl','--noproxy','*','--fail','--show-error','--connect-timeout','8','--max-time','30','-I','http://'+c['ip']+'/pki/grupo2-ca.crl'],capture=True);print(output)
            verify_http_headers(output,crl=True)
    def stage8(self):
        c=self.c
        verify_dns(self.run,c['ip'],c['domain'],c['hostname'])
        normal=self.run(['getent','ahostsv4',c['domain']],capture=True);print(normal)
        if not any(line.split()[0]==c['ip'] for line in normal.splitlines() if line.split()):raise Failure('Resolvedor normal não retornou o IP esperado; --resolve não substitui esta verificação.')
        self.run(['curl','--noproxy','*','--fail','--show-error','--connect-timeout','8','--max-time','30']+(['--cacert','/etc/pki/tls/certs/grupo2-ca.crt'] if self.option=='A' else [])+['-I','https://'+c['domain']+'/'])
        self.local_tests()
        services=['named','httpd']+(['crond'] if self.option=='B' else [])
        self.run(['systemctl','is-active']+services);self.run(['systemctl','is-enabled']+services)
        self.run(['firewall-cmd','--zone='+c['zone'],'--list-all'])
        print('Testes locais aprovados. Execute agora clientes/windows11.ps1 como administrador no Windows, ou clientes/linux-mint.sh no Mint. Esses scripts testam acesso externo e confiança. Navegador e reinício ainda exigem confirmação do usuário.')
        if self.option=='A':print('No cliente A, confira SHA-256 antes de importar CA. O certificado do servidor é assinado pela CA; a raiz interna é autoassinada.')
        print('Para validar persistência: reinicie manualmente com sudo reboot e retome pela etapa 8; rode novamente o cliente. Não ligar outro servidor com o mesmo IP.')

STAGES=[('Base da VM e pacotes','Ítalo','Verifica Rocky, pacotes, atualização opcional, firewalld, relógio e SELinux.'),('Rede e IP fixo','Matheus e Marcos Rezende','Exige NAT + Host-Only já criados; pede confirmação extra antes de mexer em rede.'),('Domínio e certificado','Ítalo','A: CA privada e CRL. B: conta DuckDNS externa, token oculto, staging e produção.'),('BIND e zonas','Ítalo','Backups, escuta restrita, zonas direta/reversa e regra DNS.'),('Apache HTTP','Marcos','Pacotes faltantes, página, início e regra HTTP.'),('VirtualHost','Sérgio','Domínio, DocumentRoot, logs e validação de sintaxe.'),('SSL e HTTPS','Sérgio','Certificado, CRL ou cadeia pública, redirecionamento e recarga.'),('Testes finais','Daniel','DNS UDP/TCP, TLS, HTTP 301 -> 200 e serviços habilitados.')]

def main(argv=None):
    parser=argparse.ArgumentParser(description='Instalação guiada Rocky HTTPS A/B. Sem --yes: todas as alterações são confirmadas.',allow_abbrev=False)
    parser.add_argument('--option',choices=['A','B'],required=True);parser.add_argument('--plan',action='store_true',help='Mostrar etapas sem alterar nada e sem precisar de root');parser.add_argument('--start',type=int,choices=range(1,9),help='Iniciar em uma etapa; não elimina seus pré-requisitos')
    args=parser.parse_args(argv)
    if args.plan:
        print('Opção',args.option)
        for i,(title,owner,desc) in enumerate(STAGES,1):print(f'{i}. {title} — {owner}\n   {desc}')
        return 0
    if os.geteuid()!=0:print('Abra uma sessão root com sudo -i, entre na pasta clonada e execute novamente. --plan não exige root.');return 2
    if not sys.stdin.isatty():print('Use terminal interativo. Não execute por pipe; senhas e decisões precisam de TTY.');return 2
    try:
        release=Path('/etc/os-release').read_text()
        if not re.search(r'(?m)^ID=["\']?rocky',release) or not re.search(r'(?m)^VERSION_ID=["\']?9(?:\.|["\']?$)',release):raise Failure('Instalador de servidor suporta Rocky Linux 9.x. Não executar no hospedeiro Mint.')
        for cmd in ('dnf','rpm','nmcli'):
            if not shutil.which(cmd):raise Failure('Pré-requisito de servidor ausente: '+cmd)
        os.umask(0o077)
        inst=Installer(args.option);inst.configure()
        print('Nenhuma etapa seguinte executa sem confirmação. Digite parar para sair; o estado fica salvo. Não use este assistente numa máquina que hospeda serviços não relacionados sem revisar o plano.')
        for number,(title,owner,desc) in enumerate(STAGES,1):
            if args.start and number<args.start:continue
            print(f'\n=== {number}/8 • {title} • {owner} ===\n{desc}')
            done=number in inst.state['done']
            choices='executar/pular/parar' if done or args.start else 'executar/parar'
            answer=input(f'Etapa {"já concluída; " if done else ""}o que deseja? [{choices}] ').strip().lower()
            if answer in ('parar','p','', 'sair'):raise Stop('Parada solicitada; retome executando o mesmo script.')
            if answer=='pular' and (done or args.start):
                inst.save(f'Etapa {number} pulada explicitamente');continue
            if answer not in ('executar','e','continuar'):raise Stop('Escolha não reconhecida; nenhuma etapa executada.')
            try:
                getattr(inst,'stage'+str(number))()
                if number not in inst.state['done']:inst.state['done'].append(number)
                inst.save(f'Etapa {number} concluída');print('Etapa concluída. Você decide se quer a próxima.')
            except (Failure,Stop) as e:
                inst.save(f'Etapa {number} interrompida: '+str(e));raise
        print('Fluxo encerrado. Estado:',inst.statefile);return 0
    except Stop as e:print('\nPARADO:',e);return 0
    except (Failure,OSError,ValueError) as e:print('\nFALHA:',e,'\nCorrija a causa e retome; não reemita certificados às cegas.');return 1
    except (KeyboardInterrupt,EOFError):print('\nInterrompido pelo usuário. Nenhuma próxima etapa executada.');return 130

if __name__=='__main__':sys.exit(main())
