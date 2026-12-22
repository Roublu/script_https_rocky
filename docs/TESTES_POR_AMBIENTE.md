# Testes por ambiente e etapa

Use o domínio/IP da opção escolhida. Apenas um clone `.50` ligado. Scripts pedem
confirmação; recusar/pular um teste não produz aprovação desse teste.

| Após a parte | Servidor Rocky | Windows 11 hospedeiro | Mint hospedeiro |
|---|---|---|---|
| 1 | Release, pacotes, NTP, SELinux | Conferir VirtualBox disponível | Conferir VirtualBox disponível |
| 2 | `ip a`, `ip route`, `nmcli` | Interface Host-Only no mesmo /24 | `ip a` e rota para `.50` |
| 3 | SAN, emissor, datas, propósito e cadeia | Aguardar publicação/HTTPS antes de concluir confiança | Mesma condição; B usa nome DuckDNS |
| 4 | checkzone/checkconf; A UDP/TCP e PTR | Cliente com `-SomenteDNS` | Cliente com `--somente-dns` |
| 5 | HTTP por loopback e IP, listener :80 | `curl.exe --noproxy "*" -I http://192.168.20.50/` | `curl --noproxy '*' -I http://192.168.20.50/` |
| 6 | `httpd -S`, HTTP pelo nome | Resolução normal precisa estar preparada | Preparar resolução do site; `hosts` não comprova BIND |
| 7/8 | TLS, 301→200, serviços, firewall, resolução normal | Cliente completo; A importa CA conferida e verifica CRL | Cliente completo; A confere explicitamente CRL com OpenSSL |
| Após reboot | Retomar `--start 8` | Repetir `-SomenteTestes` | Repetir `--somente-testes` |

No Windows, execute o assistente como administrador do usuário do navegador,
fora da sessão SSH. No Mint, execute como usuário comum; sudo aparece somente
nas alterações aprovadas. A pasta de relatórios é perguntada; ela não precisa
ser Downloads nem a mesma pasta usada por outro integrante.

Critérios: DNS retorna o IP e PTR esperados; HTTP inicial 200; após TLS, HTTPS
200 e HTTP 301 seguido de 200. A precisa de CRL acessível/válida e CA confiada.
Mint não deve ser descrito como Schannel: o teste A de CRL é explícito. Na B,
curl Mint valida TLS público, sem afirmar checagem automática de revogação.

Os manuais revisados trazem também comandos avulsos, sem exigir os scripts.
Arquivos novos usam heredoc `cat <<'EOF'` no manual. `>` substitui; `>>` acrescenta.
Por isso não se deve repetir `echo >>` para adicionar blocos completos de BIND.
Validação sintática deve ocorrer antes de instalar o candidato/recarregar serviço.

Referências: [BIND / named-checkconf](https://bind9.readthedocs.io/en/stable/manpages.html)
e [Microsoft / Resolve-DnsName](https://learn.microsoft.com/en-us/powershell/module/dnsclient/resolve-dnsname).

Esta revisão foi testada no ambiente de desenvolvimento. Instalação integral
em clones reais e execução dos clientes em Windows/Mint precisam ser registradas
separadamente; os modos de teste não equivalem a uma homologação já realizada.
