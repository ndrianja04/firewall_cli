import curses
import subprocess
import re
import psutil
import os
try:
    import yaml
except ImportError:
    print("Erreur : Le module 'pyyaml' est requis. Installez-le avec 'pip install pyyaml'.")
    exit(1)

# Chemins pour la persistance
NFTABLES_CONF = "/etc/nftables.conf"
BLOCKED_APPS_FILE = "firewall_cli/blocked_apps.yaml"
CGROUP_PATH = "/sys/fs/cgroup/nointernet"

# Liste locale pour suivre les apps bloquées : {nom_app: [list of PIDs]}
blocked_apps = {}

def ensure_cgroup_setup():
    """Crée le cgroup nointernet si nécessaire."""
    try:
        if not os.path.exists(CGROUP_PATH):
            os.makedirs(CGROUP_PATH, exist_ok=True)
            with open(f"{CGROUP_PATH}/cgroup.controllers", 'r') as f:
                if 'net_cls' not in f.read():
                    return False, "cgroup v2 net_cls non supporté"
        return True, "cgroup configuré"
    except Exception as e:
        return False, f"Erreur cgroup: {str(e)}"

def assign_to_cgroup(pid):
    """Assigne un PID au cgroup nointernet."""
    try:
        with open(f"{CGROUP_PATH}/cgroup.procs", 'a') as f:
            f.write(str(pid))
        return True, "PID assigné au cgroup"
    except Exception as e:
        return False, f"Erreur assignation cgroup: {str(e)}"

def remove_from_cgroup(pid):
    """Retire un PID du cgroup (retour au cgroup parent)."""
    try:
        with open("/sys/fs/cgroup/unified/cgroup.procs", 'a') as f:
            f.write(str(pid))
        return True, "PID retiré du cgroup"
    except Exception as e:
        return False, f"Erreur retrait cgroup: {str(e)}"

def ensure_nftables_setup():
    """Vérifie et crée la table et la chaîne si elles n'existent pas, et ajoute la règle pour cgroup."""
    try:
        # Vérifier table
        result = subprocess.run("sudo nft list tables", shell=True, check=True, capture_output=True, text=True)
        if "table inet filter" not in result.stdout:
            subprocess.run("sudo nft add table inet filter", shell=True, check=True)
        
        # Vérifier chaîne
        result = subprocess.run("sudo nft list chains", shell=True, check=True, capture_output=True, text=True)
        if "chain OUTPUT" not in result.stdout:
            subprocess.run(
                "sudo nft add chain inet filter OUTPUT '{ type filter hook output priority 0 ; policy accept ; }'",
                shell=True, check=True
            )
        
        # Ajouter la règle pour bloquer le cgroup (si pas déjà présente)
        result = subprocess.run("sudo nft list ruleset", shell=True, check=True, capture_output=True, text=True)
        if "meta cgroup \"nointernet\" drop" not in result.stdout:
            subprocess.run(
                "sudo nft add rule inet filter OUTPUT meta cgroup \"nointernet\" drop",
                shell=True, check=True
            )
        return True, "nftables et cgroup configurés"
    except subprocess.CalledProcessError as e:
        return False, f"Erreur configuration nftables: {e.stderr}"

def load_blocked_apps():
    global blocked_apps
    if os.path.exists(BLOCKED_APPS_FILE):
        with open(BLOCKED_APPS_FILE, 'r') as f:
            data = yaml.safe_load(f)
            blocked_apps.update(data or {})

def save_blocked_apps():
    try:
        os.makedirs(os.path.dirname(BLOCKED_APPS_FILE), exist_ok=True)
        with open(BLOCKED_APPS_FILE, 'w') as f:
            yaml.safe_dump(blocked_apps, f)
        return True, "Liste des apps bloquées sauvegardée"
    except Exception as e:
        return False, f"Erreur sauvegarde YAML: {str(e)}"

def save_nftables_rules():
    try:
        result = subprocess.run("sudo nft list ruleset", shell=True, check=True, capture_output=True, text=True)
        with open(NFTABLES_CONF, 'w') as f:
            f.write(result.stdout)
        return True, "Règles nftables sauvegardées"
    except subprocess.CalledProcessError as e:
        return False, f"Erreur sauvegarde règles: {e.stderr}"
    except PermissionError:
        return False, f"Erreur: Permission refusée pour écrire dans {NFTABLES_CONF}"

def get_processes():
    return [(proc.info['pid'], proc.info['name'], proc.info['exe'], proc.info['uids'].real)
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'uids']) if proc.info['exe']]

def get_blocked_pids():
    try:
        with open(f"{CGROUP_PATH}/cgroup.procs", 'r') as f:
            return [int(line.strip()) for line in f if line.strip()]
    except FileNotFoundError:
        return []

def block_process(pid, app_name):
    # Vérifier configurations
    success, msg = ensure_nftables_setup()
    if not success:
        return False, msg
    success, msg = ensure_cgroup_setup()
    if not success:
        return False, msg
    
    success, msg = assign_to_cgroup(pid)
    if success:
        if app_name not in blocked_apps:
            blocked_apps[app_name] = []
        blocked_apps[app_name].append(pid)
        save_blocked_apps()
        save_nftables_rules()
    return success, msg

def unblock_process(pid, app_name):
    success, msg = remove_from_cgroup(pid)
    if success:
        if app_name in blocked_apps:
            blocked_apps[app_name].remove(pid)
            if not blocked_apps[app_name]:
                del blocked_apps[app_name]
        save_blocked_apps()
        save_nftables_rules()
    return success, msg

def get_input(stdscr, prompt):
    try:
        stdscr.addstr(curses.LINES - 2, 0, prompt)
        stdscr.refresh()
        curses.echo()
        input_str = stdscr.getstr(curses.LINES - 2, len(prompt)).decode('utf-8').strip()
        curses.noecho()
        return input_str
    except curses.error:
        return ""

def main(stdscr):
    # Charger l'état initial
    load_blocked_apps()
    # Vérifier configuration initiale
    success, msg = ensure_nftables_setup()
    if not success:
        stdscr.addstr(0, 0, f"Erreur initialisation: {msg}")
        stdscr.refresh()
        stdscr.getch()
        return
    success, msg = ensure_cgroup_setup()
    if not success:
        stdscr.addstr(0, 0, f"Erreur initialisation: {msg}")
        stdscr.refresh()
        stdscr.getch()
        return

    curses.curs_set(0)
    stdscr.keypad(True)
    curses.start_color()
    curses.init_pair(1, curses.COLOR_GREEN, curses.COLOR_BLACK)
    curses.init_pair(2, curses.COLOR_RED, curses.COLOR_BLACK)
    height, width = stdscr.getmaxyx()
    if height < 10 or width < 50:
        stdscr.addstr(0, 0, "Terminal trop petit ! Agrandissez-le.")
        stdscr.refresh()
        stdscr.getch()
        return

    left_win = curses.newwin(height - 3, width // 2, 0, 0)
    right_win = curses.newwin(height - 3, width // 2, 0, width // 2)
    focus = 'left'
    left_cursor = 0
    right_cursor = 0
    left_offset = 0
    right_offset = 0

    while True:
        processes = get_processes()
        blocked_pids = get_blocked_pids()
        active_processes = [(pid, name, exe, uid) for pid, name, exe, uid in processes if pid not in blocked_pids]
        blocked_processes = [(pid, name, exe, uid) for pid, name, exe, uid in processes if pid in blocked_pids]

        # Afficher panneau gauche
        left_win.clear()
        left_win.border()
        left_win.addstr(0, 2, "Processus actifs", curses.color_pair(1))
        for i, (pid, name, exe, uid) in enumerate(active_processes[left_offset:left_offset + height - 5]):
            attr = curses.A_REVERSE if focus == 'left' and i == left_cursor else 0
            try:
                left_win.addstr(i + 1, 1, f"{name} (PID: {pid}, UID: {uid})"[:width // 2 - 2], attr | curses.color_pair(1))
            except curses.error:
                pass
        left_win.refresh()

        # Afficher panneau droit
        right_win.clear()
        right_win.border()
        right_win.addstr(0, 2, "Processus bloqués", curses.color_pair(2))
        for i, (pid, name, exe, uid) in enumerate(blocked_processes[right_offset:right_offset + height - 5]):
            attr = curses.A_REVERSE if focus == 'right' and i == right_cursor else 0
            try:
                right_win.addstr(i + 1, 1, f"{name} (PID: {pid}, UID: {uid})"[:width // 2 - 2], attr | curses.color_pair(2))
            except curses.error:
                pass
        right_win.refresh()

        # Instructions
        try:
            stdscr.addstr(height - 3, 0, "Flèches: Naviguer | Tab: Changer panneau | Enter: Action | R: Rafraîchir | Q: Quitter")
            stdscr.addstr(height - 2, 0, "ATTENTION: Blocage par cgroup (processus individuel)")
        except curses.error:
            pass
        stdscr.refresh()

        try:
            key = stdscr.getch()
        except KeyboardInterrupt:
            break

        if key == ord('q') or key == ord('Q'):
            break
        elif key == ord('r') or key == ord('R'):
            left_cursor = 0
            right_cursor = 0
            left_offset = 0
            right_offset = 0
            continue
        elif key == curses.KEY_UP:
            if focus == 'left' and left_cursor > 0:
                left_cursor -= 1
            elif focus == 'left' and left_offset > 0:
                left_offset -= 1
            elif focus == 'right' and right_cursor > 0:
                right_cursor -= 1
            elif focus == 'right' and right_offset > 0:
                right_offset -= 1
        elif key == curses.KEY_DOWN:
            if focus == 'left' and left_cursor < len(active_processes) - 1 and left_cursor < height - 5:
                left_cursor += 1
            elif focus == 'left' and left_offset + height - 5 < len(active_processes):
                left_offset += 1
            elif focus == 'right' and right_cursor < len(blocked_processes) - 1 and right_cursor < height - 5:
                right_cursor += 1
            elif focus == 'right' and right_offset + height - 5 < len(blocked_processes):
                right_offset += 1
        elif key == 9:  # Tab
            focus = 'right' if focus == 'left' else 'left'
            left_cursor = min(left_cursor, len(active_processes) - 1 if active_processes else 0)
            right_cursor = min(right_cursor, len(blocked_processes) - 1 if blocked_processes else 0)
        elif key in [curses.KEY_ENTER, 10, 13]:
            if focus == 'left' and active_processes:
                selected = active_processes[left_offset + left_cursor]
                pid, name, exe, uid = selected
                is_blocked = pid in get_blocked_pids()
                action = get_input(stdscr, f"{name} (PID: {pid}, {'bloqué' if is_blocked else 'actif'}) : (B)loquer / (D)ébloquer / (R)etour ? ")
                if action.lower() == 'b' and not is_blocked:
                    success, msg = block_process(pid, name)
                    try:
                        stdscr.addstr(height - 2, 0, msg + " Appuyez pour continuer...")
                    except curses.error:
                        pass
                    stdscr.getch()
                elif action.lower() == 'd' and is_blocked:
                    success, msg = unblock_process(pid, name)
                    try:
                        stdscr.addstr(height - 2, 0, msg + " Appuyez pour continuer...")
                    except curses.error:
                        pass
                    stdscr.getch()
            elif focus == 'right' and blocked_processes:
                selected = blocked_processes[right_offset + right_cursor]
                pid, name, exe, uid = selected
                success, msg = unblock_process(pid, name)
                try:
                    stdscr.addstr(height - 2, 0, msg + " Appuyez pour continuer...")
                except curses.error:
                    pass
                stdscr.getch()

if __name__ == '__main__':
    curses.wrapper(main)
