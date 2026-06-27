#!/usr/bin/env python3
"""
KernelSU-Next Manual Hooks Patcher
Untuk kernel Mithorium 4.19 (msm8937 / mi8937)

Cara pakai:
    python3 apply_ksu_hooks.py <path_to_kernel_source>

Contoh:
    python3 apply_ksu_hooks.py kernel/xiaomi/mithorium-4.19/kernel

Script ini akan OTOMATIS menemukan lokasi yang tepat dan menyisipkan hooks.
Backup file asli akan dibuat dengan ekstensi .orig

Letakkan file ini di direktori utama dari source code AOSP nya
"""

import sys
import os
import re
import shutil

BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RESET  = "\033[0m"

def log_ok(msg):   print(f"{GREEN}[OK]{RESET}  {msg}")
def log_err(msg):  print(f"{RED}[ERR]{RESET} {msg}")
def log_info(msg): print(f"{CYAN}[*]{RESET}   {msg}")
def log_warn(msg): print(f"{YELLOW}[!]{RESET}   {msg}")

def backup_file(path):
    backup = path + ".orig"
    if not os.path.exists(backup):
        shutil.copy2(path, backup)
        log_info(f"Backup dibuat: {backup}")
    else:
        log_warn(f"Backup sudah ada, skip: {backup}")

def read_file(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()

def write_file(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)

def already_patched(content, marker):
    return marker in content

# ─────────────────────────────────────────────────────────────────────────────
# HOOK 1: fs/exec.c — ksu_handle_execveat
# ─────────────────────────────────────────────────────────────────────────────
def patch_exec_c(kernel_root):
    fpath = os.path.join(kernel_root, "fs", "exec.c")
    if not os.path.exists(fpath):
        log_err(f"Tidak ditemukan: {fpath}")
        return False

    content = read_file(fpath)

    MARKER = "ksu_handle_execveat"
    if already_patched(content, MARKER):
        log_warn("fs/exec.c sudah di-patch, skip.")
        return True

    # Cari deklarasi fungsi do_execveat_common
    # Pattern: static int do_execveat_common(...) {
    pattern = re.compile(
        r'(static\s+int\s+do_execveat_common\s*\([^)]*\)\s*\{)',
        re.MULTILINE
    )
    m = pattern.search(content)
    if not m:
        log_err("fs/exec.c: Tidak bisa menemukan fungsi do_execveat_common!")
        log_warn("Cari manual dan tambahkan setelah baris pembuka fungsi.")
        return False

    insert_pos = m.end()

    hook_code = (
        "\n"
        "#ifdef CONFIG_KSU\n"
        "\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\n"
        "#endif\n"
    )

    new_content = content[:insert_pos] + hook_code + content[insert_pos:]
    backup_file(fpath)
    write_file(fpath, new_content)
    log_ok("fs/exec.c — hook ksu_handle_execveat berhasil ditambahkan.")
    return True


# ─────────────────────────────────────────────────────────────────────────────
# HOOK 2: fs/open.c — ksu_handle_faccessat
# ─────────────────────────────────────────────────────────────────────────────
def patch_open_c(kernel_root):
    fpath = os.path.join(kernel_root, "fs", "open.c")
    if not os.path.exists(fpath):
        log_err(f"Tidak ditemukan: {fpath}")
        return False

    content = read_file(fpath)

    MARKER = "ksu_handle_faccessat"
    if already_patched(content, MARKER):
        log_warn("fs/open.c sudah di-patch, skip.")
        return True

    # Cari do_faccessat (ada di kernel 4.19+) atau sys_faccessat
    pattern = re.compile(
        r'((?:static\s+)?int\s+do_faccessat\s*\([^)]*\)\s*\{'
        r'|SYSCALL_DEFINE3\s*\(\s*faccessat\s*,[^)]*\)\s*\{)',
        re.MULTILINE
    )
    m = pattern.search(content)
    if not m:
        # Fallback: cari sys_faccessat
        pattern2 = re.compile(
            r'((?:asmlinkage\s+)?long\s+sys_faccessat\s*\([^)]*\)\s*\{)',
            re.MULTILINE
        )
        m = pattern2.search(content)

    if not m:
        log_err("fs/open.c: Tidak bisa menemukan fungsi faccessat!")
        log_warn("Cari manual fungsi do_faccessat atau sys_faccessat.")
        return False

    insert_pos = m.end()

    hook_code = (
        "\n"
        "#ifdef CONFIG_KSU\n"
        "\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);\n"
        "#endif\n"
    )

    new_content = content[:insert_pos] + hook_code + content[insert_pos:]
    backup_file(fpath)
    write_file(fpath, new_content)
    log_ok("fs/open.c — hook ksu_handle_faccessat berhasil ditambahkan.")
    return True


# ─────────────────────────────────────────────────────────────────────────────
# HOOK 3: fs/read_write.c — ksu_handle_vfs_read
# ─────────────────────────────────────────────────────────────────────────────
def patch_read_write_c(kernel_root):
    fpath = os.path.join(kernel_root, "fs", "read_write.c")
    if not os.path.exists(fpath):
        log_err(f"Tidak ditemukan: {fpath}")
        return False

    content = read_file(fpath)

    MARKER = "ksu_handle_vfs_read"
    if already_patched(content, MARKER):
        log_warn("fs/read_write.c sudah di-patch, skip.")
        return True

    # Cari ssize_t vfs_read(...)
    pattern = re.compile(
        r'(ssize_t\s+vfs_read\s*\([^)]*\)\s*\{)',
        re.MULTILINE
    )
    m = pattern.search(content)
    if not m:
        log_err("fs/read_write.c: Tidak bisa menemukan fungsi vfs_read!")
        return False

    insert_pos = m.end()

    hook_code = (
        "\n"
        "#ifdef CONFIG_KSU\n"
        "\tksu_handle_vfs_read(&file, &buf, &count, &pos);\n"
        "#endif\n"
    )

    new_content = content[:insert_pos] + hook_code + content[insert_pos:]
    backup_file(fpath)
    write_file(fpath, new_content)
    log_ok("fs/read_write.c — hook ksu_handle_vfs_read berhasil ditambahkan.")
    return True


# ─────────────────────────────────────────────────────────────────────────────
# HOOK 4: drivers/input/input.c — ksu_handle_input_handle_event
# ─────────────────────────────────────────────────────────────────────────────
def patch_input_c(kernel_root):
    fpath = os.path.join(kernel_root, "drivers", "input", "input.c")
    if not os.path.exists(fpath):
        log_err(f"Tidak ditemukan: {fpath}")
        return False

    content = read_file(fpath)

    MARKER = "ksu_handle_input_handle_event"
    if already_patched(content, MARKER):
        log_warn("drivers/input/input.c sudah di-patch, skip.")
        return True

    # Cari static void input_handle_event(...)
    pattern = re.compile(
        r'(static\s+void\s+input_handle_event\s*\([^)]*\)\s*\{)',
        re.MULTILINE
    )
    m = pattern.search(content)
    if not m:
        log_err("drivers/input/input.c: Tidak bisa menemukan fungsi input_handle_event!")
        return False

    insert_pos = m.end()

    hook_code = (
        "\n"
        "#ifdef CONFIG_KSU\n"
        "\tksu_handle_input_handle_event(&type, &code, &value);\n"
        "#endif\n"
    )

    new_content = content[:insert_pos] + hook_code + content[insert_pos:]
    backup_file(fpath)
    write_file(fpath, new_content)
    log_ok("drivers/input/input.c — hook ksu_handle_input_handle_event berhasil ditambahkan.")
    return True


# ─────────────────────────────────────────────────────────────────────────────
# VERIFIKASI: Cek apakah KernelSU-Next sudah ada di kernel
# ─────────────────────────────────────────────────────────────────────────────
def verify_ksu_present(kernel_root):
    ksu_dir = os.path.join(kernel_root, "drivers", "kernelsu")
    ksu_next_dir = os.path.join(kernel_root, "KernelSU-Next")
    if os.path.isdir(ksu_dir):
        log_ok(f"KernelSU-Next ditemukan di: {ksu_dir}")
        return True
    elif os.path.isdir(ksu_next_dir):
        log_ok(f"KernelSU-Next ditemukan di: {ksu_next_dir}")
        return True
    else:
        log_err("KernelSU-Next TIDAK ditemukan di kernel source!")
        log_warn("Jalankan setup.sh dari repo KernelSU-Next terlebih dahulu.")
        return False


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    print()
    print(f"{BOLD}{CYAN}══════════════════════════════════════════════════════{RESET}")
    print(f"{BOLD}{CYAN}  KernelSU-Next Manual Hooks Patcher — Mithorium 4.19 {RESET}")
    print(f"{BOLD}{CYAN}══════════════════════════════════════════════════════{RESET}")
    print()

    if len(sys.argv) < 2:
        print(f"Penggunaan: python3 {sys.argv[0]} <path_ke_kernel_source>")
        print(f"Contoh:    python3 {sys.argv[0]} kernel/xiaomi/mithorium-4.19/kernel")
        sys.exit(1)

    kernel_root = sys.argv[1].rstrip("/")

    if not os.path.isdir(kernel_root):
        log_err(f"Path tidak ditemukan atau bukan direktori: {kernel_root}")
        sys.exit(1)

    log_info(f"Kernel source: {os.path.abspath(kernel_root)}")
    print()

    # Cek KSU ada
    if not verify_ksu_present(kernel_root):
        print()
        log_err("Hentikan. Jalankan setup.sh KSU-Next terlebih dahulu.")
        sys.exit(1)

    print()
    print(f"{BOLD}Menerapkan hooks...{RESET}")
    print()

    results = {
        "fs/exec.c":                  patch_exec_c(kernel_root),
        "fs/open.c":                  patch_open_c(kernel_root),
        "fs/read_write.c":            patch_read_write_c(kernel_root),
        "drivers/input/input.c":      patch_input_c(kernel_root),
    }

    print()
    print(f"{BOLD}═══════════════════ HASIL ═══════════════════{RESET}")
    semua_ok = True
    for f, ok in results.items():
        status = f"{GREEN}SUKSES{RESET}" if ok else f"{RED}GAGAL {RESET}"
        print(f"  {status}  {f}")
        if not ok:
            semua_ok = False

    print()
    if semua_ok:
        log_ok("Semua hooks berhasil diterapkan!")
        print()
        print(f"{YELLOW}Langkah selanjutnya:{RESET}")
        print("  1. Pastikan CONFIG_KSU=y ada di defconfig / .config kamu")
        print("  2. Jalankan build ulang dari awal (clean build lebih aman)")
        print("  3. Jika masih error, cek file .orig untuk membandingkan")
    else:
        log_warn("Beberapa file gagal di-patch. Cek pesan error di atas.")
        log_warn("Lakukan patch manual pada file yang gagal.")

    print()

if __name__ == "__main__":
    main()
