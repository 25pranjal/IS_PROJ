import os
import json
import sys
import getpass

from hashlib import sha256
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
    # CASE 1: NO MASTER FILE
    # =========================
    if not os.path.isfile(master_file):
        print(colored("No master password found. You need to set it first.", "yellow"))

        os.makedirs("db", exist_ok=True)

        master_password = getpass.getpass("Create master password: ")
        confirm_password = getpass.getpass("Confirm master password: ")

        if master_password != confirm_password:
            print(colored("Passwords do not match ❌", "red"))
            return start(obj)

        hash_master = sha256(master_password.encode("utf-8")).hexdigest()

        with open(master_file, "w") as f:
            json.dump({"Master": hash_master}, f, indent=4)

        print(colored("Setup complete! Restart program 🔄", "green"))
        obj.generate_recovery_code()
        return


    # =========================
    # CASE 2: LOAD MASTER FILE SAFELY
    # =========================
    try:
        with open(master_file, "r") as f:
            jfile = json.load(f)

        stored_master_pass = jfile.get("Master")

        if not stored_master_pass:
            raise Exception()

    except:
        print(colored("Master password file corrupted. Resetting setup...", "red"))
        os.remove(master_file)
        return start(obj)


    # =========================
    # LOGIN LOOP
    # =========================
    while attempts < MAX_ATTEMPTS:
        master_password = getpass.getpass("Enter Your Master Password: ")

        spinner = Halo(text=colored("Unlocking", "green"),
                       color="green", spinner=obj.dots_)
        spinner.start()

        if sha256(master_password.encode("utf-8")).hexdigest() == stored_master_pass:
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
                new_hash = sha256(new_pass.encode("utf-8")).hexdigest()

                with open(master_file, "w") as f:
                    json.dump({"Master": new_hash}, f, indent=4)

                print(colored("Master password reset successful 🔄", "green"))
            else:
                print(colored("Passwords do not match ❌", "red"))
        else:
            print(colored("Invalid recovery code ❌", "red"))

    exit_program()


# =========================
# RUN
# =========================
if __name__ == "__main__":
    obj = DataManip()
    start(obj)