import psutil
import click
import subprocess
import os
import re

@click.group()
def cli():
    """CLI pour contrôler l'accès internet des applications."""
    pass

@cli.command()
def list_processes():
    """Liste les processus en cours avec leurs chemins."""
    for proc in psutil.process_iter(['pid', 'name', 'exe']):
        if proc.info['exe']:
            print(f"PID: {proc.info['pid']}, Name: {proc.info['name']}, Path: {proc.info['exe']}")

@cli.command()
def list_rules():
    """Liste les règles nftables actives."""
    try:
        result = subprocess.run(
            "sudo nft -a list chain inet filter OUTPUT",
            shell=True,
            check=True,
            capture_output=True,
            text=True
        )
        print("Règles actives dans la chaîne OUTPUT :")
        print(result.stdout)
    except subprocess.CalledProcessError as e:
        print(f"Erreur lors de la récupération des règles nftables : {e}")
        print(f"Sortie stderr : {e.stderr}")

@cli.command()
@click.argument('app_name')
def block(app_name):
    """Bloque l'accès internet d'une application par son nom."""
    found = False
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'uids']):
        if proc.info['name'].lower() == app_name.lower() and proc.info['exe']:
            found = True
            uid = proc.info['uids'].real
            cmd = f"sudo nft add rule inet filter OUTPUT skuid {uid} drop"
            try:
                result = subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
                print(f"Accès internet bloqué pour {app_name} (UID: {uid})")
            except subprocess.CalledProcessError as e:
                print(f"Erreur lors de l'application de la règle nftables : {e}")
                print(f"Sortie stderr : {e.stderr}")
            break
    if not found:
        print(f"Aucune application nommée '{app_name}' trouvée avec un chemin exécutable.")

@cli.command()
@click.argument('app_name')
def unblock(app_name):
    """Débloque l'accès internet d'une application par son nom."""
    found = False
    for proc in psutil.process_iter(['pid', 'name', 'exe', 'uids']):
        if proc.info['name'].lower() == app_name.lower() and proc.info['exe']:
            found = True
            uid = proc.info['uids'].real
            try:
                result = subprocess.run(
                    "sudo nft -a list chain inet filter OUTPUT",
                    shell=True,
                    check=True,
                    capture_output=True,
                    text=True
                )
                handle = None
                for line in result.stdout.splitlines():
                    if f"skuid {uid} drop" in line:
                        match = re.search(r'# handle (\d+)', line)
                        if match:
                            handle = match.group(1)
                            break
                if handle:
                    cmd = f"sudo nft delete rule inet filter OUTPUT handle {handle}"
                    try:
                        subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
                        print(f"Accès internet débloqué pour {app_name} (UID: {uid})")
                    except subprocess.CalledProcessError as e:
                        print(f"Erreur lors de la suppression de la règle nftables : {e}")
                        print(f"Sortie stderr : {e.stderr}")
                else:
                    print(f"Aucune règle trouvée pour skuid {uid}")
            except subprocess.CalledProcessError as e:
                print(f"Erreur lors de la récupération des règles nftables : {e}")
                print(f"Sortie stderr : {e.stderr}")
            break
    if not found:
        print(f"Aucune application nommée '{app_name}' trouvée avec un chemin exécutable.")

if __name__ == '__main__':
    cli()
