# Manutenção e recuperação

## A: CRL privada não é renovada por cron

O certificado de servidor dura 365 dias no roteiro; a CRL dura 30 dias. Um certificado ainda válido pode ser rejeitado se a CRL vencer. Registre `nextUpdate` e publique uma CRL nova antes desse prazo e depois de uma revogação.

Em sessão root, gere e confira:

```bash
sudo -i
```

Após o prompt root:

```bash
openssl ca -config /root/ca-grupo2/revogacao/ca-crl.conf \
  -gencrl -out /root/ca-grupo2/revogacao/grupo2-ca.crl.pem

openssl crl -in /root/ca-grupo2/revogacao/grupo2-ca.crl.pem \
  -noout -verify -CAfile /root/ca-grupo2/ca.crt

openssl crl -in /root/ca-grupo2/revogacao/grupo2-ca.crl.pem \
  -noout -lastupdate -nextupdate
```

Pare se a assinatura não for `verify OK`. Só então publique:

```bash
openssl crl -in /root/ca-grupo2/revogacao/grupo2-ca.crl.pem \
  -outform DER -out /var/www/html/pki/grupo2-ca.crl.novo
chmod 644 /var/www/html/pki/grupo2-ca.crl.novo
restorecon -v /var/www/html/pki/grupo2-ca.crl.novo
mv /var/www/html/pki/grupo2-ca.crl.novo /var/www/html/pki/grupo2-ca.crl
restorecon -v /var/www/html/pki/grupo2-ca.crl
curl --noproxy '*' -I http://192.168.20.50/pki/grupo2-ca.crl
exit
```

A publicação é estática e não exige restart Apache. A senha da CA continua sendo solicitada pelo OpenSSL; não incluí-la em script/cron. A atualização de CRL não revoga automaticamente um certificado. Não reinicializar `index.txt`, `crlnumber` ou `ca.srl`.

O instalador reutiliza certificados válidos e recusa sobrescrever estado inválido/incompleto. Para renovar certificado vencido ou mudar SAN, faça emissão em arquivo novo, confira chave/CA/SAN/CDP, registre o serial e só então troque a cópia implantada com backup. Recriar a raiz exigiria reinstalar confiança nos clientes; não é a forma normal de renovar um certificado final.

## B: cliente ACME

O cron roda como root e o cliente usa destinos e hook registrados. A VM precisa estar ligada com internet e token válido. Não rode `--force` em produção apenas para demonstrar o site.

Em root, conferir sem nova emissão:

```bash
/root/.acme.sh/acme.sh --info -d SEU_SUBDOMINIO.duckdns.org
crontab -l | grep -F acme.sh
systemctl is-active crond
```

Se trocar o token no DuckDNS, retome a etapa 3 da opção B. O instalador solicita a nova credencial e a salva de forma privada para a rotina. Não envie `account.conf` nem logs debug ao grupo.

`Reload successful` demonstra cópia e recarga do certificado atual. Não prova uma renovação real concluída em data futura. A CRL pública é mantida pela CA, e a política do cliente pode exigir acesso a ela durante validação.

## Recuperar configurações

Os backups têm sufixo `.antes-rocky-https-DATA`. Revise o arquivo desejado, copie-o em root para o caminho ativo e rode `named-checkconf -z` ou `apachectl configtest` antes de reiniciar/recarregar. Faça também backup privado de:

- perfis `/etc/NetworkManager/system-connections`, hostname e hosts;
- `/etc/named.conf`, `/etc/named/rocky-https-installer.zones` e arquivos `/var/named/rocky-https-*.zone`;
- `/etc/httpd`, `/var/www/html`, certificados e chaves em `/etc/pki/tls`;
- `/etc/firewalld`;
- A: `/root/ca-grupo2` inteiro e senha em local separado;
- B: `/root/.acme.sh`, token válido e cron de root;
- `/var/lib/rocky-https-installer` para a continuidade.

Esses dados incluem segredos. Não publicar no Git, ZIP de distribuição de scripts ou páginas do site. Testes locais aprovados não substituem uma restauração testada.

## Clientes

Windows: relatórios JSON na pasta escolhida. NRPT afeta só o nome exato criado pelo script. A CA A foi importada em `CurrentUser\Root` da identidade elevada exibida, não de todo usuário do PC. Se UAC foi atendido com outra conta, use o navegador correspondente ou reveja o escopo com o administrador.

Mint: relatórios na pasta escolhida; entrada do site marcada em `/etc/hosts` com backup. Esse mecanismo faz o navegador/curl localizar o site, enquanto o BIND é validado por `dig @IP`. Não é prova de split-DNS automático. A confiança adicionada via `update-ca-certificates` vale para aplicativos que usam o trust store do sistema. Firefox pode precisar de configuração própria.

Remover configuração de laboratório ou confiança deve ser uma ação planejada: identifique a regra/entrada/thumbprint exatos, preserve outros serviços e não apague o trust store inteiro. Não há desinstalador destrutivo automático nesta entrega.
