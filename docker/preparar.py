#!/usr/bin/env python3
"""Prepara configuração e secret local; pergunta antes de construir/subir o laboratório."""
import getpass
import os
from pathlib import Path
import shutil
import subprocess
import sys

from servidor import configuration


def confirm(text):
    return input(text + ' [s/N]: ').strip().lower() in ('s', 'sim')


def prepare(root):
    root = Path(root)
    if not shutil.which('docker'):
        raise RuntimeError('Instale Docker Engine + Compose no Linux ou Docker Desktop no Windows. Depois execute este preparador no hospedeiro ou na VM que receberá o Docker.')
    subprocess.run(['docker', 'compose', 'version'], check=True)
    if not confirm('Preparar os arquivos locais da opção A em Docker?'):
        return
    envfile = root / '.env'
    if envfile.exists():
        print('.env existente será preservado. Veja docker compose config para conferir.')
    else:
        print('127.0.0.1: Docker no próprio Windows/Mint. 192.168.20.50: Docker dentro da VM Rocky com esse IP.')
        public_ip = input('IP de acesso/publicação [127.0.0.1]: ').strip() or '127.0.0.1'
        config = configuration({'LAB_PUBLIC_IP': public_ip})
        with envfile.open('x') as stream:
            stream.write('LAB_PUBLIC_IP=' + config['ip'] + '\n')
            stream.write('LAB_DOMAIN=' + config['domain'] + '\nLAB_HOSTNAME=' + config['hostname'] + '\n')
        envfile.chmod(0o600)
    secret_dir = root / '.secrets'
    secret_dir.mkdir(mode=0o700, exist_ok=True)
    secret = secret_dir / 'ca_password'
    if secret.exists():
        if len(secret.read_bytes().strip()) < 12:
            raise RuntimeError('O secret existente é curto; confira o arquivo sem substituir a senha de uma CA já existente.')
        print('Senha existente preservada; ela precisa corresponder à CA do volume.')
    else:
        password = getpass.getpass('Crie uma senha da CA com pelo menos 12 caracteres: ')
        if len(password) < 12 or '\n' in password or '\r' in password:
            raise RuntimeError('Senha curta ou contém quebra de linha; prepare novamente.')
        if password != getpass.getpass('Repita a senha: '):
            raise RuntimeError('Confirmação diferente; secret não criado.')
        fd = os.open(secret, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(password + '\n')
        password = ''
    subprocess.run(['docker', 'compose', 'config', '--quiet'], cwd=root, check=True)
    print('Portas TCP 53/80/443 e UDP 53 precisam estar livres no IP escolhido. Volume novo cria uma CA própria do Docker.')
    if confirm('Construir a imagem e iniciar Apache/BIND agora?'):
        subprocess.run(['docker', 'compose', 'up', '--build', '-d'], cwd=root, check=True)
        print('Aguarde healthy em docker compose ps. Leia docs/DOCKER_OPCAO_A.md para confiar na CA e testar o cliente.')
    else:
        print('Preparação concluída. Para iniciar depois: docker compose up --build -d')


if __name__ == '__main__':
    try:
        prepare(Path(__file__).resolve().parents[1])
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print('PARADO:', error, file=sys.stderr)
        sys.exit(1)
    except (EOFError, KeyboardInterrupt):
        print('Interrompido; nenhuma próxima ação executada.')
        sys.exit(130)
