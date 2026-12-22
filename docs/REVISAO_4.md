# Revisão 4 — continuidade das VMs e correções dos assistentes

Revisão de 22/12/2026. Os instaladores continuam interativos e separados em A/B.

| Ponto encontrado | Correção |
|---|---|
| A atualização de hosts removia todos os nomes da linha que já tivesse o IP do servidor. | Atualiza somente os nomes gerenciados, conservando outros aliases, localhost e comentários. Restaura o contexto SELinux. |
| Repetir a etapa 3 regravava CSR/extensões mesmo com certificado válido. | Reutiliza o certificado sem regravar esses arquivos; conserva a configuração CRL existente. |
| Certificado sem chave ou banco CRL parcial podiam levar à criação de novos arquivos. | Interrompe e pede restauração do estado original, sem gerar chave substituta nem banco vazio. |
| A implantação direta da etapa 7 não conferia o par certificado/chave antes das cópias. | Confere as chaves públicas antes de implantar, nas duas opções. |
| O named.conf ativo era substituído antes da validação sintática. | Valida um candidato temporário com `named-checkconf -z`, depois instala com backup. |
| A recuperação de qualquer erro da etapa 4 tentava reiniciar named. | Só tenta recuperar por reinício se houve tentativa de reiniciar; rejeitar candidato não reinicia o serviço atual. |
| HTTP básico podia aceitar redirecionamento como sucesso. | Exige 200 na parte 5; na validação final exige 301 seguido de 200. |
| O teste HEAD de CRL podia aceitar uma página HTML com 200. | Servidor e Windows exigem 200 sem redirecionamento e `application/pkix-crl`. Mint já interpreta/verifica o arquivo e agora limita a conexão TLS a 30 segundos. |
| `parar` não era aceito em todas as perguntas sim/não. | Aceita `parar`, `sair` e `p`, sem executar a próxima ação. |
| Argumentos poderiam trocar a opção do wrapper executado. | A/B fixadas nos seus wrappers; tentativa de troca é rejeitada, inclusive abreviação. |
| O modo DNS do Windows exigia ferramentas HTTP desnecessárias. | `-SomenteDNS` verifica somente o comando DNS de que precisa. |
| Ausência de OpenSSL bloqueava a entrada antes da instalação de pacotes. | A verificação/instalação fica na etapa que o utiliza, com confirmação. VirtualHost/HTTPS também verificam seus utilitários necessários. |

## Quem recebeu os OVAs A das etapas 3 e 4

Esses dois checkpoints são **somente da opção A**. A opção B continua em outro
clone, com seu próprio domínio e certificado público. O script não baixa nem
importa OVAs: isso continua no VirtualBox do hospedeiro.

Na pasta clonada, confira o plano sem alterações:

```bash
./instalar-opcao-a.sh --plan
```

Abra root separadamente e entre novamente na pasta real do projeto. Para quem
recebeu a etapa 3 e conferiu seus arquivos, a próxima parte é:

```bash
./instalar-opcao-a.sh --start 4
```

Quem recebeu a etapa 4 deve primeiro repetir os testes DNS do TXT. Depois:

```bash
./instalar-opcao-a.sh --start 5
```

`--start` não certifica as etapas anteriores nem as marca como concluídas.
Não pede repetir geração de CA, certificado ou banco das partes já recebidas.
Se algum pré-requisito estiver ausente, pare e confira o repasse correspondente.
Em especial, certificado antigo sem CDP não é automaticamente convertido em
uma emissão nova ao executar a parte 7.

## Validação

Execute os testes Python e a sintaxe Bash sem privilégios:

```bash
python3 -m unittest discover -s tests -v
bash -n instalar-opcao-a.sh instalar-opcao-b.sh clientes/linux-mint.sh
```

Com PowerShell disponível no computador de desenvolvimento:

```powershell
pwsh -NoProfile -File ./tests/validate_windows.ps1
```

Esse último teste usa o parser e funções isoladas com respostas simuladas. Não
instala NRPT, importa CA nem substitui um ensaio real no Windows 11. A validação
Python inclui OpenSSL real em diretório temporário e testes controlados de
rollback/candidato; não executa BIND, DNF ou APT reais no servidor.

Referências dos comandos: [BIND / named-checkconf](https://bind9.readthedocs.io/en/stable/manpages.html#named-checkconf-named-configuration-file-syntax-checking-tool)
e [Microsoft / Resolve-DnsName](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname).

A instalação integral dos assistentes revisados continua pendente de execução
em clones reais Rocky e nos hospedeiros Windows/Mint. Nada nesta revisão publica
arquivos no GitHub nem altera as VMs já entregues.
