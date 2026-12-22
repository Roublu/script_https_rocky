#!/usr/bin/env python3
"""Cliente Linux Mint/Ubuntu: testes e configuração opcional com consentimento."""
import argparse,datetime,getpass,hashlib,ipaddress,json,os,re,shlex,shutil,socket,subprocess,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'lib'))
from installer import ask,require,fqdn,Failure,Stop,atomic,verify_dns

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--option',choices=['A','B']);p.add_argument('--server',default='192.168.20.50');p.add_argument('--domain');p.add_argument('--somente-testes',action='store_true');p.add_argument('--somente-dns',action='store_true');p.add_argument('--hostname',default='srv.apachehttps.com.br');p.add_argument('--plan',action='store_true');a=p.parse_args(argv)
    if a.plan:
        print('1. Dependências com confirmação apt; 2. DNS UDP/TCP/PTR; 3. hosts opcional com backup; 4. CA A opcional com SHA256; 5. HTTPS/CRL; 6. relatório. --somente-dns encerra após BIND e não exige HTTPS. Execute no HOSPEDEIRO Mint, normalmente sem sudo.');return 0
    if not sys.stdin.isatty():print('Execute em terminal interativo.');return 2
    report=[];folder=None
    def event(step,status,detail):report.append({'time':datetime.datetime.now().isoformat(),'stage':step,'status':status,'detail':detail})
    def run(args,capture=False,input_text=None,ok=(0,),timeout=None):
        print('+',shlex.join([str(x) for x in args]));r=subprocess.run([str(x) for x in args],text=True,capture_output=capture,input=input_text,timeout=timeout)
        if r.returncode not in ok:
            if capture:print(r.stdout or '',r.stderr or '')
            raise Failure('Comando falhou: '+shlex.join([str(x) for x in args]))
        return r.stdout.strip() if capture else r.returncode
    def step(name,description,fn):
        print('\n=== '+name+' ===\n'+description)
        if not ask('Continuar esta etapa?'):event(name,'PULADA','Escolha do usuário');return
        try:fn();event(name,'OK','Concluída')
        except BaseException:event(name,'INTERROMPIDA','Veja mensagem no terminal');raise
    try:
        if not Path('/etc/debian_version').exists():raise Failure('Cliente destinado ao Mint/Ubuntu/Debian. Não use no servidor Rocky.')
        if os.geteuid()==0:print('Aviso: você está como root; a pasta padrão será /root. É preferível executar como usuário comum e fornecer sudo apenas nas mudanças aprovadas.')
        option=a.option or input('Servidor ligado: A (CA interna) ou B (pública)? ').strip().upper()
        if option not in ('A','B'):raise Failure('Opção inválida.')
        server=str(ipaddress.IPv4Address(a.server));domain=fqdn(a.domain or ('www.apachehttps.com.br' if option=='A' else 'grupo2-rocky-https.duckdns.org'))
        print('Pré-requisitos: Host-Only no VirtualBox, host com IP diferente do servidor na mesma rede, apenas um clone .50 ligado. Mudanças em hosts/CA e apt serão perguntadas; nenhum DNS geral será alterado.')
        folder=Path(input('Pasta de relatórios/certificados ['+str(Path.home()/'RockyHTTPS')+']: ').strip() or Path.home()/'RockyHTTPS').expanduser()
        if not folder.exists():require('Criar pasta '+str(folder)+'?');folder.mkdir(parents=True,mode=0o700)
        if not folder.is_dir():raise Failure('O caminho precisa ser diretório.')
        def deps():
            wanted={'dig':'dnsutils'} if a.somente_dns else {'curl':'curl','dig':'dnsutils','openssl':'openssl','scp':'openssh-client','update-ca-certificates':'ca-certificates'}
            missing=sorted(set(pkg for cmd,pkg in wanted.items() if not shutil.which(cmd)))
            if missing:
                print('Pacotes necessários:',', '.join(missing));require('Executar sudo apt-get update e instalar os ausentes?')
                run(['sudo','apt-get','update']);run(['sudo','apt-get','install','-y']+missing)
        step('1. Ferramentas','Verificar ferramentas e pedir autorização antes de apt.',deps)
        for cmd in (('dig',) if a.somente_dns else ('curl','dig','openssl')):
            if not shutil.which(cmd):raise Failure('Falta '+cmd+'. Retome a etapa 1.')
        def network():
            verify_dns(run,server,domain,fqdn(a.hostname))
            if not a.somente_dns:
                with socket.create_connection((server,443),timeout=8):print('TCP 443: OK')
        step('2. Rede e BIND','Consultas A UDP/TCP e PTR; sem mudar IP. Só o modo completo exige HTTPS.',network)
        if a.somente_dns:
            print('Modo DNS encerrado. Veja o relatório: etapas puladas não são aprovadas. Não configura hosts nem CA e não exige porta 443.');return 0
        if not a.somente_testes:
            def hosts():
                print('Para não depender do resolvedor específico do Mint, opção simples: entrada hosts só para o site. Isso NÃO substitui a consulta explícita ao BIND da etapa 2. Não será alterado DNS global de NetworkManager/resolved.')
                require('Criar/atualizar entrada isolada em /etc/hosts, com backup?')
                start='# BEGIN ROCKY HTTPS '+domain;end='# END ROCKY HTTPS '+domain
                old=Path('/etc/hosts').read_text()
                body=re.sub(re.escape(start)+r'.*?'+re.escape(end)+r'\n?','',old,flags=re.S)
                for line in body.splitlines():
                    words=line.split('#',1)[0].split()
                    if domain in words[1:]:raise Failure('Domínio já aparece fora do bloco gerenciado em /etc/hosts. Revise manualmente; entrada não sobrescrita.')
                new=body.rstrip()+'\n'+start+'\n'+server+' '+domain+'\n'+end+'\n'
                backup='/etc/hosts.antes-rocky-https-'+datetime.datetime.now().strftime('%Y%m%d%H%M%S')
                run(['sudo','cp','-a','/etc/hosts',backup]);print('Backup:',backup)
                run(['sudo','tee','/etc/hosts'],input_text=new,capture=True)
            step('3. Nome no hospedeiro','Configuração opcional para o navegador/curl; pular se já resolve corretamente.',hosts)
            if option=='A':
                def trust():
                    ca_input=input('Caminho de ca.crt já copiado, ou Enter para SCP: ').strip()
                    if ca_input:ca=Path(ca_input).expanduser()
                    else:
                        if not shutil.which('scp'):raise Failure('Instale openssh-client ou copie apenas o certificado público por outro meio.')
                        user=input('Usuário SSH [aula]: ').strip() or 'aula'
                        if not re.fullmatch(r'[a-z_][a-z0-9_-]*',user):raise Failure('Usuário inválido.')
                        ca=folder/'grupo2-ca.crt'
                        if ca.exists():require('Substituir cópia local existente da CA?')
                        print('Na console da VM: sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256. Compare fingerprint ao aceitar SSH; nunca copiar ca.key.')
                        run(['scp','-o','HostKeyAlgorithms=ssh-ed25519',user+'@'+server+':/etc/pki/tls/certs/grupo2-ca.crt',ca])
                    calculated=hashlib.sha256(ca.read_bytes()).hexdigest();print('SHA256 local:',calculated)
                    print('Na console VM: sha256sum /etc/pki/tls/certs/grupo2-ca.crt')
                    expected=input('SHA256 confiável da console (somente 64 caracteres): ').strip().lower()
                    if not re.fullmatch(r'[0-9a-f]{64}',expected) or calculated!=expected:raise Failure('SHA256 não coincide. Confiança não instalada.')
                    info=run(['openssl','x509','-in',ca,'-noout','-subject','-issuer','-dates','-ext','basicConstraints'],capture=True);print(info)
                    if 'CA:TRUE' not in info:raise Failure('Arquivo não é uma CA.')
                    require('Confiar nesta CA no sistema Mint inteiro via update-ca-certificates? Isso afeta aplicativos que usam a confiança do sistema.')
                    dest='/usr/local/share/ca-certificates/rocky-https-'+calculated[:16]+'.crt'
                    run(['sudo','install','-o','root','-g','root','-m','644',ca,dest]);run(['sudo','update-ca-certificates'])
                    atomic(folder/'ca-local-path.txt',str(ca.resolve())+'\n',0o600)
                    event('Confiança CA','OK','SHA256 '+calculated+'; destino '+dest)
                    print('Firefox pode usar configuração própria de confiança. Teste o navegador; não ignore alertas.')
                step('4. Confiança da CA interna','Importação opcional com conferência de hash; exige sudo.',trust)
            else:print('Opção B: não importar CA interna ou staging. Usar raízes públicas do sistema.')
        def tls():
            addresses={x[4][0] for x in socket.getaddrinfo(domain,443,type=socket.SOCK_STREAM)}
            if server not in addresses:raise Failure('Resolvedor normal não retornou o servidor. Configure hosts ou split-DNS antes de continuar.')
            for scheme,flags in [('https','-I'),('http','-IL')]:
                output=run(['curl','--noproxy','*','--fail','--show-error','--connect-timeout','8','--max-time','30',flags,scheme+'://'+domain+'/'],capture=True);print(output)
                codes=re.findall(r'HTTP/\S+\s+(\d+)',output)
                if not codes or codes[-1]!='200' or (scheme=='http' and codes[0]!='301'):raise Failure('Resposta diferente de HTTPS 200 / HTTP 301 -> 200.')
            if option=='A':
                print('curl/OpenSSL do Linux não busca CRL automaticamente como o Schannel. Vamos verificar a CRL assinada explicitamente.')
                der=folder/'grupo2-ca.crl';pem=folder/'grupo2-ca.crl.pem';leaf=folder/'servidor.crt'
                run(['curl','--noproxy','*','--fail','--show-error','--max-time','30','-o',der,'http://'+server+'/pki/grupo2-ca.crl'])
                run(['openssl','crl','-inform','DER','-in',der,'-out',pem])
                bundle='/etc/ssl/certs/ca-certificates.crt'
                result=run(['openssl','s_client','-connect',server+':443','-servername',domain,'-verify_hostname',domain,'-verify_return_error','-CAfile',bundle],capture=True,input_text='',timeout=30)
                match=re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',result,re.S)
                if not match:raise Failure('Não foi possível extrair certificado do servidor.')
                atomic(leaf,match.group(0)+'\n')
                run(['openssl','verify','-CAfile',bundle,'-CRLfile',pem,'-crl_check','-purpose','sslserver','-verify_hostname',domain,leaf])
                run(['openssl','crl','-in',pem,'-noout','-lastupdate','-nextupdate'])
            else:print('TLS público validado. curl do Mint não equivale à política de revogação do Schannel; teste Windows registra essa política separadamente.')
        step('5. HTTPS, redirecionamento e CRL A','Sem -k, sem --cacert no curl e sem desativar verificações.',tls)
        if ask('Você verificou também a página no navegador SEM alerta de certificado?'):event('Navegador','OK','Confirmação explícita do usuário')
        else:event('Navegador','PENDENTE','Não confirmado')
        print('Após sudo reboot na VM, repita com --somente-testes. Não ligar outro servidor com o mesmo IP.')
        return 0
    except Stop as e:print('PARADO:',e);event('Execução','PARADA',str(e));return 0
    except (Failure,OSError,ValueError,subprocess.SubprocessError) as e:print('FALHA:',e);event('Execução','FALHA',str(e));return 1
    except (KeyboardInterrupt,EOFError):print('Interrompido.');return 130
    finally:
        if folder and folder.is_dir():
            out=folder/('resultado-mint-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S')+'.json')
            atomic(out,json.dumps(report,ensure_ascii=False,indent=2)+'\n',0o600);print('Relatório:',out)

if __name__=='__main__':sys.exit(main())
