#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
Windows 11 / PowerShell 5.1. Execute como administrador do usuário de teste.
Não altera ExecutionPolicy, não desativa TLS/revogação e não registra tokens.
#>
[CmdletBinding()]
param(
    [ValidateSet('A','B')][string]$Opcao,
    [string]$Servidor = '192.168.20.50',
    [string]$Dominio,
    [string]$Pasta,
    [switch]$SomenteTestes,
    [switch]$SomenteDNS,
    [string]$Hostname = 'srv.apachehttps.com.br'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Resultados = New-Object System.Collections.Generic.List[object]
function Perguntar([string]$Texto) {
    while ($true) {
        $r = (Read-Host "$Texto [s/N/parar]").Trim().ToLowerInvariant()
        if ($r -in @('parar','sair','p')) { throw [System.OperationCanceledException]::new('Parada solicitada pelo usuário.') }
        if ($r -in @('s','sim')) { return $true }
        if ($r -in @('','n','nao','não')) { return $false }
        Write-Host 'Responda s, n ou parar.'
    }
}
function Registrar([string]$Etapa,[string]$Estado,[string]$Detalhe) {
    $script:Resultados.Add([pscustomobject]@{ Hora=(Get-Date).ToString('o'); Etapa=$Etapa; Estado=$Estado; Detalhe=$Detalhe })
}
function Etapa([string]$Nome,[string]$Descricao,[scriptblock]$Acao) {
    Write-Host "`n=== $Nome ===" -ForegroundColor Cyan
    Write-Host $Descricao
    if (-not (Perguntar 'Continuar esta etapa?')) { Registrar $Nome 'PULADA' 'Escolha do usuário'; return }
    try { & $Acao; Registrar $Nome 'OK' 'Concluída sem erro' }
    catch { Registrar $Nome 'FALHA' $_.Exception.Message; throw }
}
function Curl-Teste([string]$Url,[bool]$Seguir,[bool]$CRL=$false) {
    $a = @('--noproxy','*','--silent','--show-error','--fail','--connect-timeout','8','--max-time','30')
    if ($Seguir) { $a += '-IL' } else { $a += '-I' }
    $a += $Url
    $ErrorActionPreference='Continue'
    $saida = & curl.exe @a 2>&1
    $codigo = $LASTEXITCODE
    $texto = ($saida | ForEach-Object { "$_" }) -join "`n"
    Write-Host $texto
    if ($codigo -ne 0) { throw "curl falhou ($codigo): $texto. Não usar -k nem desativar revogação." }
    $status = @([regex]::Matches($texto,'HTTP/\S+\s+(\d{3})') | ForEach-Object { $_.Groups[1].Value })
    if ($status.Count -eq 0 -or $status[-1] -ne '200') { throw 'Resposta final não foi HTTP 200.' }
    if ($Seguir -and ($status.Count -lt 2 -or $status[0] -ne '301')) { throw 'Esperado HTTP 301 seguido de 200.' }
    if ($CRL -and ($status.Count -ne 1 -or $texto -notmatch '(?im)^Content-Type:\s*application/pkix-crl(?:\s*;[^\r\n]*)?\s*$')) { throw 'CRL precisa responder 200 sem redirecionamento e com Content-Type application/pkix-crl.' }
    Registrar 'HTTP/TLS' 'OK' ($Url+' -> '+($status -join ' -> '))
}
try {
    if ($env:OS -ne 'Windows_NT') { throw 'Este script é para Windows 11, não para a VM Rocky.' }
    $identidade=[Security.Principal.WindowsIdentity]::GetCurrent().Name
    Write-Host "Usuário elevado: $identidade. A CA será confiada somente neste usuário."
    Write-Host 'Pré-requisitos: rede Host-Only no VirtualBox, IP do hospedeiro na mesma /24, apenas um servidor com .50 ligado, BIND/Apache preparados. A precisa do certificado público e SHA-256 conferido na console da VM. B precisa de certificado público de produção.'
    if (-not $Opcao) { $Opcao=(Read-Host 'Qual opção está ligada: A (interna) ou B (pública)?').Trim().ToUpperInvariant() }
    if ($Opcao -notin @('A','B')) { throw 'Opção inválida.' }
    $ipObj=$null
    if (-not [Net.IPAddress]::TryParse($Servidor,[ref]$ipObj) -or $ipObj.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'IPv4 do servidor inválido.' }
    if (-not $Dominio) { if ($Opcao -eq 'A') { $Dominio='www.apachehttps.com.br' } else { $Dominio='grupo2-rocky-https.duckdns.org' } }
    $Dominio=$Dominio.ToLowerInvariant().TrimEnd('.')
    if ($Dominio -notmatch '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$') { throw 'Domínio inválido.' }
    if (-not $Pasta) {
        $padrao=Join-Path $env:USERPROFILE 'RockyHTTPS'
        $entrada=Read-Host "Pasta local para certificado/relatórios [$padrao]; pode usar F:\Downloads"
        if ($entrada) { $Pasta=$entrada } else { $Pasta=$padrao }
    }
    if (-not (Test-Path -LiteralPath $Pasta -PathType Container)) {
        if (Test-Path -LiteralPath $Pasta) { throw 'O caminho informado existe, mas não é uma pasta.' }
        if (-not (Perguntar "Criar pasta $Pasta ?")) { throw [System.OperationCanceledException]::new('Pasta não criada.') }
        New-Item -ItemType Directory -Path $Pasta -Force | Out-Null
    }
    $Pasta=(Resolve-Path -LiteralPath $Pasta).Path
    $comandos = if ($SomenteDNS) { @('Resolve-DnsName') } else { @('Resolve-DnsName','Test-NetConnection','curl.exe') }
    foreach ($cmd in $comandos) {
        if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "Pré-requisito ausente: $cmd. Instale/ative o componente Windows e retome." }
    }
    Etapa '1. Rede e BIND' 'DNS explícito UDP/TCP e PTR. Modo SomenteDNS não exige Apache/443 nem altera NRPT/CA.' {
        if (-not $SomenteDNS) {
        $rede=Test-NetConnection -ComputerName $Servidor -Port 443
        $rede | Format-List ComputerName,RemoteAddress,RemotePort,InterfaceAlias,SourceAddress,TcpTestSucceeded | Out-Host
        if (-not $rede.TcpTestSucceeded) { throw 'Sem TCP 443. Confira adaptadores, IP do host, servidor ligado, httpd e firewall.' }
        }
        $resposta=Resolve-DnsName -Name $Dominio -Server $Servidor -Type A -DnsOnly
        $resposta | Format-Table -AutoSize | Out-Host
        if (-not @($resposta | Where-Object { $_.Type -eq 'A' -and $_.IPAddress -eq $Servidor }).Count) { throw 'BIND não retornou o IP esperado.' }
        $tcp=Resolve-DnsName -Name $Dominio -Server $Servidor -Type A -DnsOnly -TcpOnly
        $tcp | Format-Table -AutoSize | Out-Host
        if (-not @($tcp | Where-Object { $_.Type -eq 'A' -and $_.IPAddress -eq $Servidor }).Count) { throw 'DNS por TCP não retornou o IP esperado.' }
        $ptr=Resolve-DnsName -Name $Servidor -Server $Servidor -Type PTR -DnsOnly
        $ptr | Format-Table -AutoSize | Out-Host
        if (-not @($ptr | Where-Object { $_.Type -eq 'PTR' -and $_.NameHost.TrimEnd('.') -eq $Hostname.TrimEnd('.') }).Count) { throw 'PTR não corresponde ao hostname esperado.' }
    }
    if ($SomenteDNS) { Write-Host 'Fim do modo DNS. Confira relatório: etapa pulada não é aprovada. Sem alterações NRPT/CA e sem exigir HTTPS.'; return }
    if (-not $SomenteTestes) {
        Etapa '2. Resolução do nome no Windows' 'Cria apenas uma regra NRPT para o nome do site; não muda o DNS geral da placa física nem toma controle de duckdns.org.' {
            $existentes=@(Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains $Dominio })
            if ($existentes.Count) {
                foreach ($regra in $existentes) {
                    if ($regra.NameServers -ne $Servidor) { throw 'Regra NRPT existente aponta para outro DNS. Revise-a manualmente; não será substituída.' }
                }
                Write-Host 'Regra equivalente já existente; preservada.'
            } else { Add-DnsClientNrptRule -Namespace $Dominio -NameServers $Servidor -Comment "Rocky HTTPS opcao $Opcao" }
            Clear-DnsClientCache
            $r=Resolve-DnsName -Name $Dominio -Type A
            $r | Format-Table -AutoSize | Out-Host
            if (-not @($r | Where-Object { $_.Type -eq 'A' -and $_.IPAddress -eq $Servidor }).Count) { throw 'Resolução normal ainda não aponta para o servidor; confira NRPT/políticas.' }
        }
        if ($Opcao -eq 'A') {
            Etapa '3. Certificado público da CA interna' 'A chave ca.key NÃO será copiada. Confira fingerprint SSH na console e SHA-256 do certificado antes da importação.' {
                $arquivo=Read-Host 'Caminho de uma CA .crt já copiada, ou Enter para usar SCP'
                if (-not $arquivo) {
                    if (-not (Get-Command scp.exe -ErrorAction SilentlyContinue)) {
                        Write-Host 'SCP depende do recurso OpenSSH Client do Windows; a VM precisa de sshd e acesso SSH.'
                        if (-not (Perguntar 'Instalar recurso OpenSSH.Client pelo Windows Update?')) { throw 'Copie somente ca.crt por outro meio e retome informando o caminho.' }
                        Add-WindowsCapability -Online -Name 'OpenSSH.Client~~~~0.0.1.0' | Out-Host
                        if (-not (Get-Command scp.exe -ErrorAction SilentlyContinue)) { throw 'OpenSSH Client ainda indisponível; reabra o PowerShell.' }
                    }
                    $usuario=Read-Host 'Usuário SSH da VM [aula]';if (-not $usuario) { $usuario='aula' }
                    if ($usuario -notmatch '^[a-z_][a-z0-9_-]*$') { throw 'Usuário SSH inválido.' }
                    $arquivo=Join-Path $Pasta 'grupo2-ca.crt'
                    if ((Test-Path -LiteralPath $arquivo) -and -not (Perguntar 'Arquivo de destino já existe. Substituir por nova cópia?')) { throw 'Cópia não autorizada.' }
                    Write-Host 'Na console VM: sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256. Compare a identificação ao aceitar a primeira conexão.'
                    & scp.exe '-o' 'HostKeyAlgorithms=ssh-ed25519' "${usuario}@${Servidor}:/etc/pki/tls/certs/grupo2-ca.crt" $arquivo
                    if ($LASTEXITCODE -ne 0) { throw 'SCP falhou. Confira pasta local, senha de aula, sshd e fingerprint. A senha da CA não é usada aqui.' }
                }
                $arquivo=(Resolve-Path -LiteralPath $arquivo).Path
                $calculado=(Get-FileHash -Algorithm SHA256 -LiteralPath $arquivo).Hash
                Write-Host "SHA-256 local: $calculado"
                Write-Host 'Na console da VM execute: sha256sum /etc/pki/tls/certs/grupo2-ca.crt'
                $esperado=(Read-Host 'Cole SOMENTE o SHA-256 obtido pela console da VM').Trim()
                if ($esperado -notmatch '^[a-fA-F0-9]{64}$' -or $calculado -ne $esperado) { throw 'SHA-256 ausente/inválido/diferente. CA NÃO importada.' }
                $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($arquivo)
                $bc=@($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
                if ($bc.Count -ne 1) { throw 'O arquivo não declara Basic Constraints.' }
                $constraints=New-Object Security.Cryptography.X509Certificates.X509BasicConstraintsExtension
                $constraints.CopyFrom($bc[0])
                if (-not $constraints.CertificateAuthority) { throw 'O arquivo não declara CA:TRUE.' }
                if ($cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -lt (Get-Date)) { throw 'CA fora da validade; conferir relógio e certificado.' }
                $cert | Format-List Subject,Issuer,Thumbprint,NotAfter | Out-Host
                if (-not (Perguntar "Confiar nesta CA em Cert:\CurrentUser\Root para $identidade ?")) { throw [System.OperationCanceledException]::new('CA não importada.') }
                $thumb=$cert.Thumbprint
                if (-not (Test-Path "Cert:\CurrentUser\Root\$thumb")) { Import-Certificate -FilePath $arquivo -CertStoreLocation 'Cert:\CurrentUser\Root' | Out-Host }
                else { Write-Host 'Essa CA já é confiada neste usuário.' }
                Registrar 'Confiança CA' 'OK' ('Thumbprint '+$thumb+'; SHA256 '+$calculado)
            }
        } else { Write-Host 'Opção B: não importar CA privada nem raiz staging. Usar cadeia pública do sistema.' }
    }
    Etapa '4. HTTPS e redirecionamento' 'Verifica TLS com confiança do Windows, revogação ativa e resposta final 200. Não usa -k.' {
        $r=Resolve-DnsName -Name $Dominio -Type A
        if (-not @($r | Where-Object { $_.Type -eq 'A' -and $_.IPAddress -eq $Servidor }).Count) { throw 'Configure NRPT antes de testar o site pelo nome.' }
        Curl-Teste "https://$Dominio/" $false
        Curl-Teste "http://$Dominio/" $true
        if ($Opcao -eq 'A') { Curl-Teste "http://$Servidor/pki/grupo2-ca.crl" $false $true }
    }
    Etapa '5. Navegador e evidências' 'O conteúdo da página não prova sozinho ausência de alerta. Confira URL HTTPS e detalhes do certificado.' {
        if (Perguntar 'Abrir o site no navegador padrão?') { Start-Process "https://$Dominio/" }
        if (Perguntar 'Você confirmou o site correto SEM alerta de certificado?') { Registrar 'Navegador' 'OK' 'Confirmação explícita do usuário' }
        else { Registrar 'Navegador' 'PENDENTE' 'Ausência de alerta não confirmada' }
        Write-Host 'Depois de reiniciar a VM, rode novamente com -SomenteTestes. Não ligar os dois clones com o mesmo IP.'
    }
} catch {
    Write-Host "`nPARADO: $($_.Exception.Message)" -ForegroundColor Yellow
    Registrar 'Execução' 'INTERROMPIDA' $_.Exception.Message
    $script:Falhou=$true
} finally {
    if ($Pasta -and (Test-Path -LiteralPath $Pasta -PathType Container)) {
        $rel=Join-Path $Pasta ('resultado-windows-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'.json')
        ConvertTo-Json -InputObject ($script:Resultados.ToArray()) -Depth 5 | Set-Content -LiteralPath $rel -Encoding UTF8
        Write-Host "Relatório: $rel"
    }
}
if (Get-Variable -Name Falhou -Scope Script -ErrorAction SilentlyContinue) { exit 1 }
