# Rocky HTTPS — instalação guiada A/B e clientes Windows/Mint

Scripts derivados do `projeto_rocky_https_apache.txt` do Grupo 2. Eles **explicam, verificam e perguntam** antes de cada etapa e da instalação dos pacotes ausentes. É possível parar e retomar. Não existe modo `--yes` que pule os consentimentos.

**Revisão 4 — 22/12/2026:** preservação de hosts e do estado da CA, validação de
candidato BIND antes da troca, conferência certificado/chave antes de implantar
e testes HTTP/CRL mais precisos. Veja [o relatório da revisão e a continuidade
dos OVAs A das etapas 3/4](docs/REVISAO_4.md). Mantidos os modos somente DNS dos clientes.

## Arquivos

| Entrada | Executar onde | Objetivo |
|---|---|---|
| `instalar-opcao-a.sh` | VM Rocky Linux 9.x, sessão root | CA interna, certificado com CDP, CRL, BIND e Apache HTTPS |
| `instalar-opcao-b.sh` | Outra VM Rocky 9.x, sessão root | DuckDNS + Let's Encrypt DNS-01, BIND, Apache e renovação |
| `clientes/windows11.ps1` | **Hospedeiro Windows 11, PowerShell administrador** | Rede, NRPT, CA A com hash conferido e testes HTTPS |
| `clientes/linux-mint.sh` | Hospedeiro Mint/Ubuntu/Debian, usuário comum | Testes, hosts opcional e CA A opcional via sudo |

Os dois instaladores compartilham `lib/installer.py`; mantenha a pasta inteira após `git clone`. Não copie somente o `.sh`.

## 1. Pré-requisitos do servidor

- Rocky Linux 9.x **já instalado** na VM, `python3`, `dnf`, `rpm`, NetworkManager e usuário com sudo. O roteiro foi desenvolvido a partir de Rocky 9.9; não instala o SO nem o VirtualBox a partir do hóspede.
- Git para obter o repositório. Se faltar, execute `sudo dnf install git`; o DNF pedirá confirmação.
- Terminal interativo, de preferência a console do VirtualBox durante a configuração de rede.
- Dois adaptadores criados no VirtualBox: NAT e Host-Only. O script não controla a GUI do VirtualBox.
- Hospedeiro no mesmo /24 e com IP diferente do servidor. Padrões: servidor `.50`, hospedeiro `.1`, rede `192.168.20.0/24`.
- Internet para pacotes. B exige também conta/subdomínio/token DuckDNS e internet para emissão/renovação.
- Apenas **um** servidor com `192.168.20.50` ligado: base, Clone A e Clone B não podem compartilhar o IP simultaneamente.

### Obter por Git

Clone este repositório:

```bash
git clone https://github.com/Roublu/script_https_rocky.git
cd script_https_rocky
./instalar-opcao-a.sh --plan
```

O clone acima já contém a revisão 4. Se recebeu arquivos sem permissão de execução, use `bash ./instalar-opcao-a.sh --plan` ou ajuste as permissões dos wrappers. Não copie somente os wrappers: mantenha `lib/`, `clientes/`, `docs/` e `tests/`.

### Executar A ou B

Primeiro visualize o plano sem root e sem alterações:

```bash
./instalar-opcao-a.sh --plan
./instalar-opcao-b.sh --plan
```

Entre em root **separadamente** e espere o novo prompt:

```bash
sudo -i
```

Depois, entre na pasta clonada, usando o caminho real da sua instalação:

```bash
cd /home/aula/script_https_rocky
./instalar-opcao-a.sh
# OU, na outra VM:
./instalar-opcao-b.sh
```

Não execute A e B na mesma VM para a comparação. O script usa sessão root porque o acme.sh recusou `sudo /root/.acme.sh/acme.sh` no laboratório. Não corrige esse caso com `--force`.

## 2. Oito partes preservadas

| Parte | Responsável | O que o assistente faz |
|---|---|---|
| 1. Base e pacotes | Ítalo | Mostra SO, verifica pacotes, pergunta instalação/atualização, ativa serviços após consentimento |
| 2. Rede e IP fixo | Matheus e Marcos Rezende | Confere interfaces/perfis, explica Host-Only, exige `APLICAR_REDE` antes de alterar |
| 3. Domínio/certificado | Ítalo | A: cria/reutiliza CA e certificado com CRL. B: orienta cadastro e emissão pública |
| 4. BIND/zonas | Ítalo | Preserva configuração, faz backups, cria direta/reversa, valida e restringe DNS |
| 5. Apache HTTP | Marcos | Pacotes ausentes, página com consentimento, serviço e teste por IP |
| 6. VirtualHost | Sérgio | Nome do site, logs, sintaxe e teste pelo nome |
| 7. SSL/HTTPS | Sérgio | Certificado/chain, CRL A ou hook B, regras e redirecionamento |
| 8. Validação | Daniel | DNS UDP/TCP/PTR, HTTPS, HTTP 301 → 200, serviços e próximos testes no host |

Cada etapa mostra descrição e pergunta `executar` ou `parar`. Etapas concluídas também permitem `pular`. Instalação de pacotes e alterações relevantes têm confirmações próprias; uma recusa interrompe a etapa sem executar as próximas.

### Parar e retomar

O estado e os eventos ficam **fora do Git**, em `/var/lib/rocky-https-installer/A.json` ou `/var/lib/rocky-https-installer/B.json`, privados de root. Execute o mesmo script para retomar usando os parâmetros salvos. Não apagar esse arquivo para “trocar de opção” numa VM pronta: use os clones separados.

Para iniciar diretamente em uma etapa conhecida:

```bash
./instalar-opcao-a.sh --start 8
```

Isso não instala pré-requisitos anteriores. Etapas puladas são registradas; concluir um menu não prova que todas foram executadas. Ctrl+C/parar cancela as próximas ações. Operações já confirmadas (por exemplo, instalação DNF) não são desfeitas por sair do assistente.

## 3. Opção A — CA privada

- Padrão: `www.apachehttps.com.br`; hostname `srv.apachehttps.com.br`.
- Cria raiz com chave protegida por senha em `/root/ca-grupo2`; o OpenSSL pede a senha no terminal. O script não conhece nem registra essa senha.
- Certificado do Apache é assinado pela CA; a raiz é autoassinada. É PKI interna, não confiança pública automática.
- Já inclui CDP `http://IP_DO_SERVIDOR/pki/grupo2-ca.crl` para evitar o erro de revogação observado no Schannel.
- Preserva chaves, banco `index.txt`, `ca.srl` e `crlnumber`. Não reinicializa CA existente.
- Após configurar o Apache, publica a CRL por HTTP sem redirecioná-la para HTTPS.
- Os clientes importam **somente** `/etc/pki/tls/certs/grupo2-ca.crt`, após conferir seu SHA-256 na console da VM.
- A CRL tem 30 dias. É necessário renová-la/publicá-la antes de `nextUpdate`; **essa manutenção não está automatizada**, pois a chave da CA tem senha. Veja `docs/MANUTENCAO.md`.

## 4. Opção B — conta externa antes de prosseguir

O assistente explica e pergunta se você já dispõe de:

1. Conta no [DuckDNS](https://www.duckdns.org/).
2. Subdomínio registrado **sob seu controle**, por exemplo `grupo2-rocky-https.duckdns.org` se esse nome for seu. Em outra conta use outro nome disponível.
3. Email de contato ACME.
4. Token válido do painel. Se exposto, menu junto ao email → `recreate token`.

O token é lido por entrada oculta e fornecido ao processo via ambiente, nunca por argumento nem por estado do instalador. O plugin acme.sh o salva em `account.conf`, privado de root, para renovar. Não exiba esse arquivo nem use debug ao compartilhar logs.

- Baixa o cliente do [repositório oficial acme.sh](https://github.com/acmesh-official/acme.sh), mostra o commit e pergunta antes de executar o instalador.
- Oferece staging em diretório **isolado** `/root/.acme.sh-staging`, para não implantar certificado de teste por acidente.
- Pede autorização antes de emitir produção. Não usa `--force` repetidamente em produção.
- Verifica nome/finalidade/cadeia contra raízes do Rocky.
- Usa `--install-cert`, fullchain e reloadcmd após preparar o Apache.
- Configura cron; isso e o teste de hook não são prova de uma renovação real futura.
- A validação TXT é pública. O BIND fornece apenas a resolução privada do site para o laboratório.

## 5. Windows 11 — executar como administrador

**Execute no hospedeiro, fora do SSH/terminal da VM.** Abra Windows PowerShell como administrador do mesmo usuário que usará o navegador. O script exige PowerShell 5.1 ou superior e privilégios administrativos; não eleva sozinho e não altera ExecutionPolicy.

Pré-requisitos:

- Rede Host-Only criada e host com IP no mesmo /24 do servidor.
- BIND/Apache/TLS do servidor já preparados e servidor correto ligado.
- `curl.exe`, `Resolve-DnsName`, `Test-NetConnection` disponíveis.
- Para copiar CA por SCP: OpenSSH Client no Windows e servidor SSH na VM. O script oferece instalar o recurso Windows mediante confirmação; é preciso acesso ao Windows Update.
- Pasta real para arquivos/relatórios: o script pergunta. Pode ser `F:\Downloads`; não presume que `C:\Users\...\Downloads` existe.
- A: acesso à console da VM para conferir fingerprint SSH e SHA-256 da CA. Nunca copiar `ca.key`.

Na pasta clonada/extraída:

```powershell
.\clientes\windows11.ps1 -Opcao A
# OU:
.\clientes\windows11.ps1 -Opcao B -Dominio grupo2-rocky-https.duckdns.org
```

Se um arquivo baixado estiver marcado como origem da internet, revise-o e desbloqueie **somente esse arquivo** antes de executar:

```powershell
Unblock-File -LiteralPath .\clientes\windows11.ps1
```

Respeite políticas corporativas. Não use `Bypass` nem altere a política global para contornar bloqueios administrativos. Em ambientes que permitem, uma sessão com política `RemoteSigned` pode executar arquivos locais revisados; consulte o administrador se houver GPO.

O assistente pergunta antes de cada etapa e:

- testa porta 443 e BIND;
- oferece NRPT **somente para o nome do site**, sem alterar DNS geral;
- A: copia CA pública, confere SHA-256 e confirma importação em `Cert:\CurrentUser\Root`;
- B: não importa CA privada/staging;
- testa HTTPS 200 e HTTP 301 → 200 com Schannel e revogação ativa;
- A: testa CRL HTTP 200;
- pergunta se o navegador abriu sem alerta, em vez de assumir sucesso;
- salva JSON na pasta escolhida, sem senha/token.

Após reiniciar a VM:

```powershell
.\clientes\windows11.ps1 -Opcao B -SomenteTestes
```

`-SomenteTestes` não cria NRPT nem importa CA. Ainda pede consentimento para os testes e para uma pasta de relatório, se necessário.

## 6. Hospedeiro Linux Mint

Execute no **host Mint**, não dentro da VM Rocky, normalmente como usuário comum:

```bash
./clientes/linux-mint.sh --plan
./clientes/linux-mint.sh --option A
# OU:
./clientes/linux-mint.sh --option B --domain grupo2-rocky-https.duckdns.org
```

Pré-requisitos: Python 3, sudo disponível para mudanças opcionais, adaptador Host-Only e IP do host na mesma rede. O assistente verifica `curl`, `dig`, OpenSSL, SCP e ferramentas de CA e pergunta antes de `apt-get update/install` dos ausentes.

Como as versões Mint variam em NetworkManager/resolved, o script não reconfigura um resolvedor específico nem muda DNS global. Oferece uma entrada **isolada e marcada** em `/etc/hosts` para o site, com backup. A consulta explícita `dig @servidor` testa o BIND separadamente. Isso não deve ser descrito como consulta automática ao BIND para toda a navegação.

Na A, oferece copiar CA pública, comparar SHA-256 e confiar no sistema todo via `update-ca-certificates`, somente após consentimento. Firefox pode ter configuração de confiança própria; confira o navegador. Na B, usa raízes públicas.

O curl/OpenSSL padrão do Mint não faz a mesma busca automática de revogação do Schannel. Por isso o script A busca a CRL, verifica a cadeia/identidade e executa `openssl verify -crl_check` explicitamente. Não usa `-k`.

Para repetir sem mudanças de hosts/CA:

```bash
./clientes/linux-mint.sh --option A --somente-testes
```

## 7. Backups, falhas e limites

### Revisão 3 — configuração pronta e testes por ambiente

Não é necessário editar o BIND ou o VirtualHost em nano/vi para seguir o assistente.
Ele verifica pacotes, pede confirmação, gera arquivos, faz backup e valida antes de
reiniciar. O BIND também restaura `directory "/var/named";` e normaliza as diretivas
gerenciadas repetidas, incluindo `recursion`, `forwarders` e `dnssec-validation`.
Configurações desconhecidas são preservadas ou interrompem o fluxo para revisão.

**Ao terminar só a parte 4**, você já pode validar no hospedeiro, sem Apache:

```powershell
# Windows 11: PowerShell como administrador, fora do SSH
.\clientes\windows11.ps1 -Opcao A -SomenteDNS
# Para B, use -Opcao B -Dominio seu-nome.duckdns.org -SomenteDNS
```

```bash
# Linux Mint: usuário comum, fora do SSH
./clientes/linux-mint.sh --option A --somente-dns
# Para B, use --option B --domain seu-nome.duckdns.org --somente-dns
```

Esse modo confere A por UDP/TCP e PTR esperado, não exige porta 443, não cria
NRPT/hosts nem importa CA. Mint pode pedir autorização para instalar `dig` ausente;
ambos gravam relatório na pasta escolhida. Uma etapa pulada continua sendo pulada.
Se seu hostname diferir, informe `-Hostname` no Windows ou `--hostname` no Mint.

Após a parte 7, execute o cliente completo conforme as seções 5/6. Para repetir a
rodada final, use `-SomenteTestes` ou `--somente-testes`. O servidor também confere
resolução normal com `getent` e HTTPS sem `--resolve`, além dos testes separados
de DNS e de VirtualHost. Veja [a matriz de testes](docs/TESTES_POR_AMBIENTE.md).

- Mudanças em arquivos gerenciados geram `.antes-rocky-https-DATA` antes de substituição.
- BIND/Apache usam transação de arquivos: se a validação/reinício falhar, restauram esses arquivos e tentam reativar a configuração anterior.
- **Isso não reverte automaticamente pacotes, alterações de rede, serviços ou regras de firewall já confirmadas.** Leia a causa e revise o estado antes de repetir.
- Configurações de zona em includes de terceiros não são sobrescritas: o script pede migração manual para evitar duplicidade.
- Um VirtualHost conflitante é desativado somente após confirmação; arquivo que mistura HTTP/HTTPS exige revisão manual.
- Não executa reboot automaticamente. Na conclusão explica como reiniciar e repetir etapa 8/clientes.
- Não instala em massa sobre serviços de produção desconhecidos. Foi pensado para VMs de laboratório e clones.

## 8. Validação do código entregue

Execute no computador de desenvolvimento, sem privilégios:

```bash
python3 -m unittest discover -s tests -v
bash -n instalar-opcao-a.sh instalar-opcao-b.sh clientes/linux-mint.sh
```

Os testes incluem confirmação de pacotes, preservação de zonas/configuração, rollback, modo de plano sem alterações e geração real de CA/CSR/certificado/CDP/CRL em diretório temporário. Não alteram a VM do projeto. Leia `docs/VALIDACAO.md` para o que foi testado e o que ainda exige execução em Rocky/Windows/Mint reais.

## Referências

Base: TXT e testes do Grupo 2; documentação [OpenSSL](https://docs.openssl.org/3.5/), [acme.sh](https://github.com/acmesh-official/acme.sh), [DuckDNS API](https://www.duckdns.org/spec.jsp), [NRPT Windows](https://learn.microsoft.com/en-us/powershell/module/dnsclient/add-dnsclientnrptrule), [confiança Windows](https://learn.microsoft.com/en-us/powershell/module/pki/import-certificate) e [confiança Ubuntu/Mint](https://ubuntu.com/server/docs/how-to/security/install-a-root-ca-certificate-in-the-trust-store/).


## 9. Opção A com Docker — pacotes e configurações incluídos

Agora existe também uma alternativa em contêiner, sem executar o instalador de VM
no build. O [Dockerfile](Dockerfile) instala Rocky Linux 9, Apache, mod_ssl, BIND,
OpenSSL, curl e Python. O código em [docker/](docker/) prepara página,
VirtualHosts, zonas direta/reversa, CA interna, certificado e CRL.

O [compose.yaml](compose.yaml) publica DNS TCP/UDP 53, HTTP 80 e HTTPS 443,
fornece a senha da CA por secret local e mantém a PKI em volume persistente.
Chaves são geradas na primeira execução, não dentro das camadas da imagem.
O cliente ainda precisa confiar no certificado público dessa CA.

```bash
# Na máquina com Docker Engine + Compose ou Docker Desktop ativo:
git clone https://github.com/Roublu/script_https_rocky.git
cd script_https_rocky
python3 docker/preparar.py
```

No Windows, pode usar `py -3 docker/preparar.py`. O preparador pergunta o IP,
pede a senha da nova CA sem exibi-la e confirma antes de construir/subir o ambiente.

```bash
docker compose ps
docker compose logs --tail 40
python3 docker/testar.py
```

Padrão de acesso: `127.0.0.1` quando Docker está no próprio Windows/Mint. Se
Docker estiver dentro da VM Rocky com IP Host-Only `.50`, escolha `192.168.20.50`
na preparação. O domínio continua `www.apachehttps.com.br`; configure o cliente
conforme o [guia completo Docker da opção A](docs/DOCKER_OPCAO_A.md).

| Execução | O que prepara rede/serviços | Estado persistente |
|---|---|---|
| VM com scripts A/B | NetworkManager, firewalld e systemd nas oito etapas | Caminhos da revisão 4 descritos acima |
| Docker — somente A | Bridge/publicação de portas pelo Compose; Apache/BIND supervisionados no contêiner | Volume `pki` e secret local `.secrets/ca_password` |

O Docker não instala o VirtualBox/Windows/Mint, não importa OVA nem muda os
adaptadores NAT + Host-Only do hospedeiro. Também não cria usuário `aula`/SSH:
use `docker compose exec` e exporte a CA pública por `docker compose cp`.
A CA do Docker é própria: não é a mesma dos OVAs A das etapas 3/4.

A imagem usa a tag oficial `rockylinux:9`, que pode receber outra versão menor;
confira `docker compose exec servidor cat /etc/rocky-release`. Não é uma afirmação
de que a imagem Docker seja exatamente 9.9. Para requisito de versão exata,
use uma imagem previamente verificada via argumento de build `ROCKY_IMAGE`.

Validação local: testes Python com OpenSSL real e modelos de configuração.
Este ambiente de desenvolvimento não possui Docker/Podman; build e teste integral
estão preparados em [Actions](.github/workflows/docker-opcao-a.yml), mas precisam
ser executados onde haja Docker. Isso não equivale a um build já aprovado.
