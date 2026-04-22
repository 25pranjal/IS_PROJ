import sys
import getpass
import pyperclip

from termcolor import colored
from halo import Halo

from modules.encryption import DataManip
from modules.exceptions import *


class Manager:
    def __init__(self, obj: DataManip, filename: str, master_file: str, master_pass: str):
        self.obj_ = obj
        self.filename_ = filename
        self.master_file_ = master_file
        self.master_pass_ = master_pass

    # ================= MAIN LOOP =================
    def begin(self):
        while True:
            try:
                choice = self.menu_prompt()
            except UserExits:
                raise UserExits

            # EXIT
            if choice == "4":
                raise UserExits

            # ADD / UPDATE PASSWORD
            elif choice == "1":
                self.update_db()

            # LOAD PASSWORD
            elif choice == '2':
                    try:
                        result = self.load_password()

        # if not found → go back to menu
                        if result is None:
                            continue   # THIS IS THE FIX (not return, not recursion)

                        website, password = result.split(':')

                        print(colored(f"Password for {website}: {password}", "yellow"))

                        copy = input("Copy password to clipboard? (Y/N): ").strip().lower()
                        if copy == "y":
                            pyperclip.copy(password)
                            print(colored("✓ Copied", "green"))

                    except UserExits:
                                raise UserExits
            # DELETE PASSWORD
            elif choice == "3":
                self.delete_password()

            # DELETE DB
            elif choice == "5":
                try:
                    self.delete_db(self.master_pass_)
                except MasterPasswordIncorrect:
                    print(colored("Incorrect master password", "red"))

            # DELETE ALL DATA
            elif choice == "6":
                try:
                    self.delete_all_data(self.master_pass_)
                except MasterPasswordIncorrect:
                    print(colored("Incorrect master password", "red"))

    # ================= MENU =================
    def menu_prompt(self):
        print(colored("\n*Enter 'exit' at any point to exit.*\n", "magenta"))
        print("1) Add/Update a password")
        print("2) Look up a stored password")
        print("3) Delete a password")
        print("4) Exit program")
        print("5) Erase all passwords")
        print("6) Delete all data including Master Password")

        choice = input("Enter a choice: ").strip()

        if choice == "":
            return self.menu_prompt()
        if choice.lower() == "exit":
            raise UserExits

        return choice

    # ================= ADD / UPDATE =================
    def update_db(self):
        

        website = input("Enter website for updating password: ").strip()

        if website == "":
            return self.update_db()
        if website.lower() == "exit":
            raise UserExits

        try:
            password = self.obj_.get_password_input()

            if password.lower() == "exit":
                raise UserExits

            self.obj_.encrypt_data(self.filename_, password, self.master_pass_, website)

        except (EmptyField, PasswordNotLongEnough):
            print(colored("Invalid password input", "red"))
            return self.update_db()

    # ================= LOAD =================
    def load_password(self):
        

        website = input("Enter website for the password you want to retrieve: ").strip()

        if website.lower() == "exit":
            raise UserExits

        

        try:
            password = self.obj_.decrypt_data(self.master_pass_, website, self.filename_)
            return f"{website}:{password}"

        except PasswordNotFound:
            print(colored("✗ Password & website not found ✗", "red"))
            return  None

        except PasswordFileDoesNotExist:
            print(colored("DB not found", "red"))
            return self.begin()

    # ================= LIST =================
    def list_passwords(self):
        print(colored("Current Passwords Stored:", "yellow"))

        try:
            websites = self.obj_.list_passwords(self.filename_)
            for site in websites:
                print(colored(site, "yellow"))

        except PasswordFileIsEmpty:
            print(colored("--No passwords stored--", "yellow"))
            raise PasswordFileIsEmpty

        except PasswordFileDoesNotExist:
            raise PasswordFileDoesNotExist

    # ================= DELETE PASSWORD =================
    def delete_password(self):

        website = input("Which website password do you want to delete? ").strip()

        if website.lower() == "exit":
            raise UserExits

        if website == "":
            return self.delete_password()

        try:
            self.obj_.delete_password(self.filename_, website)
            print(colored(f"✓ Deleted password for {website}", "green"))

        except PasswordNotFound:
            print(colored("Website not found", "red"))
            return   # 🔥 IMPORTANT FIX

        except PasswordFileDoesNotExist:
            print(colored("DB not found", "red"))
            return

    # ================= DELETE DB =================
    def delete_db(self, stored_master):
        confirm = input("Delete ALL passwords? (Y/N): ").strip().lower()

        if confirm == "exit":
            raise UserExits

        if confirm == "y":
            entered = getpass.getpass("Enter master password: ")

            if entered.lower() == "exit":
                raise UserExits

            self.obj_.delete_db(self.filename_, stored_master, entered)
            print(colored("✓ DB Deleted", "green"))
            return self.begin()

        elif confirm == "n":
            return

    # ================= DELETE ALL =================
    def delete_all_data(self, stored_master):
        confirm = input("Delete ALL DATA including master password? (Y/N): ").strip().lower()

        if confirm == "y":
            entered = getpass.getpass("Enter master password: ")

            if entered.lower() == "exit":
                raise UserExits

            self.obj_.delete_all_data(self.filename_, self.master_file_, stored_master, entered)
            print(colored("✓ All data deleted", "green"))
            sys.exit()

        elif confirm == "n":
            return