# Análise do script e testes isolados de cabeçalhos, sem cmdlets Windows/rede/CA.
param([string]$Arquivo = (Join-Path $PSScriptRoot '..\clientes\windows11.ps1'))
$ErrorActionPreference = 'Stop'
$tokens=$null
$erros=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Arquivo).Path,[ref]$tokens,[ref]$erros)
if ($erros.Count) { $erros | Format-List; exit 1 }
$defs=$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in @('Curl-Teste','Registrar') },$false)
if ($defs.Count -ne 2) { throw 'Funções de teste não encontradas.' }
foreach ($d in $defs) { Invoke-Expression $d.Extent.Text }
$script:Resultados=New-Object System.Collections.Generic.List[object]
$script:MockHeader=''
$script:MockExit=0
function curl.exe { $global:LASTEXITCODE=$script:MockExit; $script:MockHeader }
$script:MockHeader="HTTP/1.1 200 OK`r`nContent-Type: application/pkix-crl`r`n"
Curl-Teste 'http://laboratorio/pki/ca.crl' $false $true
foreach ($header in @("HTTP/1.1 200 OK`r`nContent-Type: text/html`r`n", "HTTP/1.1 301 Moved`r`nContent-Type: application/pkix-crl`r`n")) {
    $script:MockHeader=$header
    $falhou=$false
    try { Curl-Teste 'http://laboratorio/pki/ca.crl' $false $true } catch { $falhou=$true }
    if (-not $falhou) { throw 'Resposta CRL indevida foi aceita.' }
}
$script:MockHeader="HTTP/1.1 301 Moved`r`nLocation: https://laboratorio/`r`n`r`nHTTP/2 200`r`n"
Curl-Teste 'http://laboratorio/' $true
$script:MockExit=7
$falhou=$false
try { Curl-Teste 'https://laboratorio/' $false } catch { $falhou=$true }
if (-not $falhou) { throw 'Erro de transporte foi aceito.' }
Write-Output ('OK: parser PowerShell '+$PSVersionTable.PSVersion+' e cinco cenários simulados; sem execução do cliente Windows completo.')
