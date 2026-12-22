# Validação da entrega

## Executado no ambiente de desenvolvimento

- Compilação dos módulos Python e sintaxe Bash dos três wrappers.
- Modo `--plan` das duas opções servidor e do cliente Mint, sem alterações.
- Testes unitários de nomes, detecção/consentimento de pacotes, instalação apenas dos ausentes, preservação e atualização idempotente de named.conf, backup/rollback e configuração HTTP A/B.
- Teste funcional de OpenSSL em pasta temporária: CA com chave criptografada, chave/CSR do servidor, certificado com SAN/CDP, banco, CRL assinada e verificação com `-crl_check`.
- Repetição desse fluxo para confirmar reutilização da CA/certificado e preservação do banco.
- Análise do script Windows pelo parser oficial PowerShell. A sintaxe usa recursos compatíveis com Windows PowerShell 5.1; o parser local de validação é PowerShell portátil mais recente.

## Ainda exige execução em VMs reais

A instalação completa dos novos assistentes **não foi executada** contra uma VM Rocky limpa, um Windows 11 e um Mint reais nesta entrega. Os comandos e arquitetura derivam dos testes manuais registrados no TXT, mas isso não equivale a homologar todas as combinações dos scripts.

Não foram realizadas nova emissão pública de certificado, alterações na conta DuckDNS, instalação DNF/APT real nos hosts-alvo, mudança de rede da VM, importação de CA no Windows/Mint ou renovação real futura por estes scripts durante a criação.

## Aceitação recomendada

1. Clone novo da base, snapshot inicial e apenas uma VM `.50` ligada.
2. Execute `--plan`; depois etapas uma a uma, recusando uma instalação para confirmar a parada e retomando.
3. A: valide arquivos/CDP/CRL e importe só CA conferida por hash no cliente.
4. B: use seu subdomínio e token válido, staging isolado e produção, sem repetir emissões.
5. Teste Windows com Schannel e Mint com CRL A explícita.
6. Confirme a página correta sem alerta no navegador.
7. Reinicie a VM, retome etapa 8 e rode os clientes em modo de testes.
8. Guarde JSONs/saídas sem credenciais e atualize o TXT de continuidade.

## Revisão 3 — automação e clientes por etapa

- 12 testes Python aprovados, incluindo normalização de diretivas BIND repetidas, restauração de directory, rejeição de DNS UDP/TCP/PTR incorreto e modo Mint somente DNS sem conexão HTTPS ou alteração de hosts.
- Sintaxe Bash dos wrappers e modo --plan conferidos.
- Blocos dos manuais: sintaxe Bash Rocky/Mint, geração sem duplicações e transformação de hosts testada em arquivo temporário, conservando aliases/comentários e sem duplicar após repetir.
- Nenhuma configuração do servidor ou dos hospedeiros reais foi alterada nesta revisão. A execução completa continua pendente de homologação em clones reais.

## Revisão 4 — 22/12/2026

23 testes Python aprovados, com OpenSSL real em diretório temporário e testes controlados de hosts, estado CA parcial, candidato/rollback BIND, pacotes, respostas DNS/HTTP/CRL, parada e wrappers A/B. Sintaxe Bash e modos de plano aprovados. Parser PowerShell oficial 7.7.1 e cinco cenários simulados de cabeçalhos aprovados. O cliente Windows completo não foi executado no Linux. Veja REVISAO_4.md para os achados corrigidos e a retomada dos checkpoints A/3 e A/4.
