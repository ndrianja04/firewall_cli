import curses
import subprocess
import re
import psutil
import os

# Liste locale pour suivre les apps bloquées
blocked_apps = {}  # Format : {nom_app: uid}

def get_processes():
    return [(proc.info['pid'], proc.info['name'], proc.info['exe'], proc.info['uids'].real)
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'uids']) if proc.info['exe']]

def get_blocked_uids():
    try:
        result = subprocess.run("sudo nft -a list chain inet filter OUTPUT", shell=True, check=True, capture_output=True, text=True)
        blocked = set()
        for line in result.stdout.splitlines():
            if "skuid" in line and "drop" in line:
                match = re.search(r'skuid (\d+)', line)
                if match:
                    blocked.add(int(match.group(1)))
        return blocked
    except subprocess.CalledProcessError as e:
        return set()

def block_uid(uid, app_name):
    cmd = f"sudo nft add rule inet filter OUTPUT skuid {uid} drop"
    try:
        subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
        blocked_apps[app_name] = uid
        return True, "Bloqué avec succès"
    except subprocess.CalledProcessError as e:
        return False, f"Erreur blocage: {e.stderr}"

def unblock_uid(uid, app_name):
    try:
        result = subprocess.run("sudo nft -a list chain inet filter OUTPUT", shell=True, check=True, capture_output=True, text=True)
        handle = None
        for line in result.stdout.splitlines():
            if f"skuid {uid} drop" in line:
                match = re.search(r'# handle (\d+)', line)
                if match:
                    handle = match.group(1)
                    break
        if handle:
            cmd = f"sudo nft delete rule inet filter OUTPUT handle {handle}"
            result = subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True)
            blocked_apps.pop(app_name, None)
            return True, "Débloqué avec succès"
        return False, "Aucune règle trouvée pour cet UID"
    except subprocess.CalledProcessError as e:
        return False, f"Erreur déblocage: {e.stderr}"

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
    curses.curs_set(0)
    stdscr.keypad(True)
    curses.start_color()
    curses.init_pair(1, curses.COLOR_GREEN, curses.COLOR_BLACK)
    curses.init_pair(2, curses.COLOR_RED, curses.COLOR_BLACK)
    height, width = stdscr.getmaxyx()
    if height < 10 or width < 50:  # Vérifier taille minimale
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
        blocked_uids = get_blocked_uids()
        active_processes = [(pid, name, exe, uid) for pid, name, exe, uid in processes if name not in blocked_apps]
        blocked_processes = [(pid, name, exe, uid) for pid, name, exe, uid in processes if name in blocked_apps]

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
            stdscr.addstr(height - 2, 0, "ATTENTION: Bloquer un UID affecte tous ses processus !")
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
                name, uid = selected[1], selected[3]
                is_blocked = name in blocked_apps
                action = get_input(stdscr, f"{name} ({'bloqué' if is_blocked else 'actif'}) : (B)loquer / (D)ébloquer / (R)etour ? ")
                if action.lower() == 'b' and not is_blocked:
                    success, msg = block_uid(uid, name)
                    try:
                        stdscr.addstr(height - 2, 0, msg + " Appuyez pour continuer...")
                    except curses.error:
                        pass
                    stdscr.getch()
                elif action.lower() == 'd' and is_blocked:
                    success, msg = unblock_uid(uid, name)
                    try:
                        stdscr.addstr(height - 2, 0, msg + " Appuyez pour continuer...")
                    except curses.error:
                        pass
                    stdscr.getch()
            elif focus == 'right' and blocked_processes:
                selected = blocked_processes[right_offset + right_cursor]
                name, uid = selected[1], selected[3]
                success, msg = unblock_uid(uid, name)
                try:
                    stdscr.addstr(height - 2, 0, msg + " Appuyez pour continuer...")
                except curses.error:
                    pass
                stdscr.getch()

if __name__ == '__main__':
    curses.wrapper(main)
