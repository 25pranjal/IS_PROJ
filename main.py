import os
import json
import sys
import getpass
import hashlib
import base64

from termcolor import colored
from halo import Halo

from modules.encryption import DataManip
from modules.exceptions import UserExits, PasswordFileDoesNotExist
from modules.menu import Manager


def exit_program():
    print(colored("Exiting...", "red"))
    sys.exit()


def start(obj: DataManip):
    MAX_ATTEMPTS = 3
    attempts = 0

    master_file = "db/masterpassword.json"

    # =========================
    # CASE 1: NO MASTER FILE OR EMPTY FILE
    # =========================
    if not os.path.isfile(master_file):
        print(colored("No master password found. You need to set it first.", "yellow"))
        setup_new_vault(obj, master_file)
        return
    
    # Check if file is empty or contains invalid data
    try:
        with open(master_file, "r") as f:
            content = f.read().strip()
            if not content:
                print(colored("Master password file is empty. Resetting...", "yellow"))
                setup_new_vault(obj, master_file)
                return
            
            f.seek(0)
            stored_master_hash = json.load(f)
            
            if not stored_master_hash:
                print(colored("Master password file is empty. Resetting...", "yellow"))
                setup_new_vault(obj, master_file)
                return
                
    except json.JSONDecodeError:
        print(colored("Master password file is corrupted. Resetting...", "yellow"))
        setup_new_vault(obj, master_file)
        return

    # =========================
    # LOGIN LOOP
    # =========================
    while attempts < MAX_ATTEMPTS:
        master_password = getpass.getpass("Enter Your Master Password: ")

        spinner = Halo(text=colored("Unlocking", "green"),
                       color="green", spinner=obj.dots_)
        spinner.start()

        # Verify using the secure method
        if obj.verify_master_password(master_password, stored_master_hash):
            spinner.stop()
            print(colored(f"{obj.checkmark_} Access Granted!", "green"))

            menu = Manager(
                obj,
                "db/passwords.json",
                master_file,
                master_password
            )

            try:
                menu.begin()
            except UserExits:
                exit_program()

            return

        else:
            spinner.stop()
            attempts += 1
            print(colored(
                f"{obj.x_mark_} Incorrect password. Attempts left: {MAX_ATTEMPTS - attempts}",
                "red"
            ))


    # =========================
    # LOCK SYSTEM
    # =========================
    print(colored("System Locked 🔒 Too many failed attempts!", "red"))

    choice = input("Recover using recovery code? (yes/no): ")

    if choice.lower() == "yes":
        code = input("Enter Recovery Code: ")

        if obj.verify_recovery_code(code):
            print(colored("Recovery successful ✅", "green"))

            new_pass = getpass.getpass("Enter new master password: ")
            confirm_pass = getpass.getpass("Confirm new master password: ")

            if new_pass == confirm_pass:
                new_hash = obj.hash_master_password(new_pass)

                with open(master_file, "w") as f:
                    json.dump(new_hash, f, indent=4)

                print(colored("Master password reset successful 🔄", "green"))
                print(colored("Please restart the program", "yellow"))
                sys.exit(0)
            else:
                print(colored("Passwords do not match ❌", "red"))
        else:
            print(colored("Invalid recovery code ❌", "red"))

    exit_program()


def setup_new_vault(obj: DataManip, master_file: str):
    """Helper function to set up a new vault"""
    os.makedirs("db", exist_ok=True)

    master_password = getpass.getpass("Create master password: ")
    confirm_password = getpass.getpass("Confirm master password: ")

    if master_password != confirm_password:
        print(colored("Passwords do not match ❌", "red"))
        return setup_new_vault(obj, master_file)

    # Hash master password using PBKDF2 (secure method)
    hashed_data = obj.hash_master_password(master_password)

    with open(master_file, "w") as f:
        json.dump(hashed_data, f, indent=4)

    print(colored("Setup complete! ✅", "green"))
    print(colored("Please restart the program to use your vault.", "yellow"))
    obj.generate_recovery_code()
    sys.exit(0)


# =========================
# RUN
# =========================
if __name__ == "__main__":
    print(colored("=" * 60, "cyan"))
    print(colored("🔐 SECURE PASSWORD MANAGER", "cyan"))
    print(colored("Using PBKDF2 + AES-256 for maximum security", "cyan"))
    print(colored("=" * 60, "cyan"))
    obj = DataManip()
    start(obj)