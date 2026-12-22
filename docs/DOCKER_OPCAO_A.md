# Opção A com Docker — Apache HTTPS, BIND e CA interna

Esta alternativa é um laboratório em contêiner. O código da revisão 4 para VM
continua disponível; Docker usa uma entrada própria, sem tentar iniciar systemd,
NetworkManager ou firewalld dentro do contêiner.

## O que fica pronto

| Arquivo | Responsabilidade |
|---|---|
| `Dockerfile` | Instala pacotes e copia os programas de configuração para a imagem Rocky Linux 9. |
| `compose.yaml` | Rede bridge, portas 53 TCP/UDP, 80/443 TCP, secret e volume. |
| `docker/preparar.py` | Confirmação inicial, escolha do IP, criação da senha local e oferta de build/subida. |
| `docker/servidor.py` | CA, certificado, CRL, zonas, Apache, validação, supervisão e manutenção. |
| `docker/testar.py` | Saúde interna e acesso pelas portas publicadas, com verificação TLS; reinício opcional. |
| `.github/workflows/docker-opcao-a.yml` | Build e teste integral em um runner que possui Docker. |

O Dockerfile é a receita da **imagem**. Portas, volumes e senha são configurações
da **execução**, por isso ficam no Compose/secret. Colocar tudo em um único
Dockerfile não substitui essas configurações do host. Este pacote reúne as peças
para reproduzir o ambiente sem editar manualmente BIND e Apache.

## Antes de começar

- Docker Engine com plugin Compose no Linux, ou Docker Desktop ativo no Windows,
  usando contêineres Linux. Python 3 executa o preparador e os testes no host.
- Internet para clonar/construir/baixar pacotes. Depois de construída a imagem,
  a opção A não depende de CA pública ou DuckDNS.
- Portas TCP **53, 80, 443** e UDP **53** livres **no IP escolhido**. Um BIND/Apache
  já instalado no mesmo endereço pode impedir a publicação.
- Escolha um dos cenários abaixo. O Docker não configura adaptadores do VirtualBox.

| Onde executa Docker | `LAB_PUBLIC_IP` | Onde executar o cliente |
|---|---|---|
| Próprio Windows 11 ou Mint | `127.0.0.1` | No mesmo computador, fora do contêiner/SSH. |
| Dentro da VM Rocky com Host-Only `.50` | `192.168.20.50` | Hospedeiro `.1`, com Host-Only já configurado. Pare BIND/Apache nativos que ocupem as mesmas portas antes de escolher este modo. |

O BIND retorna esse **IP publicado**, não o IP interno do bridge. Isso permite
usar o mesmo domínio no Docker Desktop e no cenário com VM. Por padrão as portas
ficam em loopback, sem publicação em todas as interfaces.

## Instalação e primeira execução

```bash
git clone https://github.com/Roublu/script_https_rocky.git
cd script_https_rocky
python3 docker/preparar.py
```

No Windows, também pode executar `py -3 docker/preparar.py`. Acesso ao Docker é
pré-requisito; o programa explica a ausência, não instala o Docker automaticamente.
No Linux, use uma conta autorizada a acessar o daemon Docker.

O preparador:

1. Pergunta se pode criar os arquivos locais.
2. Pergunta o IP e cria `.env` com domínio/hostname/IP, sem senha.
3. Lê uma senha nova de pelo menos 12 caracteres e confirma sem exibir.
4. Salva em `.secrets/ca_password`, usado como arquivo secret em `/run/secrets/ca_password`.
5. Valida o Compose e pergunta se pode construir e iniciar.

Arquivos existentes não são substituídos. `.env`, `.secrets` e exportações estão
ignorados pelo Git; chaves/certificados locais também não entram no contexto da
imagem. Proteja esses arquivos com as permissões da conta do sistema hospedeiro.

Se preferiu apenas preparar:

```bash
docker compose up --build -d
docker compose ps
docker compose logs --tail 40
```

Aguarde `healthy`. Uma imagem nova cria sua **própria CA Docker** na primeira
execução; não usa a chave da CA dos OVAs. A raiz é autoassinada, enquanto o
certificado do servidor é assinado por essa CA.

O nome do site é `www.apachehttps.com.br`. Sua resolução no cliente precisa
apontar ao IP escolhido; digitar o nome na URL antes disso não prepara o DNS.

## Configurações e arquivos gerados

| Local no contêiner | Conteúdo |
|---|---|
| `/var/lib/rocky-https/pki` | Volume persistente, privado: CA criptografada, certificado/chave, serial, banco, contador e CRL. |
| `/var/lib/rocky-https/pki/estado.json` | Identidade do laboratório e serial das zonas. Mudança de domínio/IP no mesmo volume é recusada para evitar trocar confiança silenciosamente. |
| `/etc/named.conf` | DNS autoritativo para as zonas do laboratório, sem recursão e sem transferência de zona. |
| `/var/named/grupo2-direta.zone` | A/CNAME do site para o IP publicado. |
| `/var/named/grupo2-reversa.zone` | PTR do IP publicado para `srv.apachehttps.com.br`. |
| `/etc/httpd/conf.d/ssl.conf` | VirtualHost HTTPS; preserva as políticas do pacote e aponta ao certificado persistente. |
| `/etc/httpd/conf.d/grupo2-http.conf` | HTTP 301 para HTTPS, com exceção `/pki/`. |
| `/var/www/html/index.html` | Página da opção A em Docker. |
| `/var/www/html/pki/grupo2-ca.crl` | CRL DER pública em HTTP, sem redirecionamento. |
| `/var/www/html/pki/grupo2-ca.crt` | Somente o certificado público da CA. |

O BIND deste contêiner **não é um resolvedor geral da internet**. Use regra NRPT
por domínio no Windows ou o procedimento isolado do Mint; não aponte o DNS de
toda a rede física para um servidor autoritativo sem recursão.

A PKI e a sintaxe dos serviços são conferidas antes de iniciar. DNS, HTTP e HTTPS são testados pelo healthcheck após os serviços subirem.
Se Apache ou BIND encerrar, o supervisor termina o contêiner; a política do
Compose permite tentar recuperar. Um volume PKI parcial não é recriado por cima.

## Conferência inicial

```bash
docker compose exec -T servidor python3 /app/docker/servidor.py health
docker compose exec servidor cat /etc/rocky-release
docker compose exec servidor httpd -S
docker compose exec servidor named-checkconf -z
python3 docker/testar.py
```

O teste usa a CA exportada para uma conexão TLS específica, sem instalar confiança
global no computador. Confere HTTPS 200, HTTP 301, CRL 200, saúde DNS interna e,
quando `dig` existe no host, também consultas DNS pelas portas publicadas. Se não
houver `dig`, o relatório registra esse teste externo como pendente.

Para testar persistência com um reinício explícito do serviço:

```bash
python3 docker/testar.py --reiniciar
```

Relatório: `exportados/resultado-docker.json`. Isso não substitui conferir o
navegador nem a confiança do cliente Windows/Mint.

## Exportar a CA pública e testar no Windows 11

No diretório do projeto, em PowerShell:

```powershell
New-Item -ItemType Directory -Force exportados | Out-Null
docker compose cp servidor:/var/lib/rocky-https/pki/ca.crt ./exportados/grupo2-ca.crt
Get-FileHash -Algorithm SHA256 ./exportados/grupo2-ca.crt
docker compose exec -T servidor sha256sum /var/lib/rocky-https/pki/ca.crt
```

Compare os hashes. Abra PowerShell **como administrador do mesmo usuário do
navegador**, fora do contêiner/SSH, e rode o cliente existente:

```powershell
.\clientes\windows11.ps1 -Opcao A -Servidor 127.0.0.1 -Dominio www.apachehttps.com.br
```

Se Docker estiver na VM, troque `127.0.0.1` por `192.168.20.50`. Na pergunta da
CA já copiada, informe o caminho real de `exportados/grupo2-ca.crt`; não escolha
SCP. O contêiner não possui usuário `aula` nem SSH. O cliente confere hash,
oferece NRPT/confiança e testa HTTPS/redirecionamento/CRL.

Se já há regra NRPT do mesmo domínio apontando à VM antiga, o cliente preserva
essa regra e avisa sobre conflito. Ajuste apenas a regra desse laboratório ou
use outro domínio configurado desde a preparação. Não misture duas CAs/sites
com o mesmo nome sem registrar qual cenário está ativo.

## Cliente Linux Mint

```bash
mkdir -p exportados
docker compose cp servidor:/var/lib/rocky-https/pki/ca.crt ./exportados/grupo2-ca.crt
sha256sum ./exportados/grupo2-ca.crt
docker compose exec -T servidor sha256sum /var/lib/rocky-https/pki/ca.crt
./clientes/linux-mint.sh --option A --server 127.0.0.1 --domain www.apachehttps.com.br
```

Compare os hashes e informe o caminho da CA já exportada quando solicitado.
O cliente oferece entrada hosts isolada, confiança com consentimento e CRL
explícita via OpenSSL. Use `.50` se Docker estiver na VM. Uma entrada hosts antiga
do mesmo domínio pode exigir revisão; não sobrescreva configuração de outro site.
Confira também o navegador; Firefox pode manter confiança própria.

## Manutenção e persistência

A cada hora e ao iniciar, o programa verifica a PKI. Renova a CRL quando faltam
até 7 dias e o certificado final quando faltam até 30 dias, preservando a chave,+a CA e o banco. Recarrega Apache após renovar a folha. A CA raiz **não** é renovada
automaticamente; rotação exige planejar confiança nos clientes.

Essa rotina usa o secret da senha disponível no contêiner. É uma CA de laboratório
online; não é a operação manual/offline da VM. Ela não depende de internet para
emitir, mas o volume e a senha precisam permanecer íntegros e privados.

```bash
docker compose stop
docker compose start
# Ou remover apenas os contêineres/rede, preservando os volumes:
docker compose down
docker compose up -d
```

Não remova o volume `pki` nem use `down --volumes` no seu laboratório sem backup:
isso remove a CA e sua continuidade. Preserve também `.secrets/ca_password` em
local separado/protegido. Alterar a senha do arquivo não recriptografa a chave.
Mudança de IP/domínio de um volume pronto é uma migração planejada, não motivo
para apagar o banco e criar uma CA sem atualizar os clientes.

## Versão Rocky e validação da entrega

`ROCKY_IMAGE` usa `rockylinux:9` por padrão, conforme a imagem oficial. A versão
menor efetiva deve ser conferida. Para fixar versão/digest, escolha uma imagem
verificada e forneça esse valor ao argumento de build; não basta chamar o projeto
de Rocky 9.9 para assegurar que toda reconstrução futura use exatamente 9.9.

Os testes locais usam OpenSSL real em pasta temporária e conferem preservação da
PKI e templates. **O ambiente que preparou estes arquivos não possui Docker nem
Podman; não foi executado um build ou um contêiner completo aqui.** O workflow
de Actions faz build, teste de portas, TLS/CRL e reinício quando executado no GitHub.
O workflow está preparado, não há uma execução remota aprovada nesta entrega.

Fontes: [imagem oficial Rocky](https://hub.docker.com/_/rockylinux),
[Dockerfile](https://docs.docker.com/reference/dockerfile),
[volumes](https://docs.docker.com/engine/storage/volumes/) e
[secrets do Compose](https://docs.docker.com/compose/how-tos/use-secrets/).
