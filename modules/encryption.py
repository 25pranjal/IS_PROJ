import json
import re
import string
import os
import random
import secrets
import hashlib
import getpass

from Crypto.Cipher import AES
from halo import Halo
from termcolor import colored

from modules.exceptions import *


class DataManip:
    def __init__(self):
        self.dots_ = {"interval": 80, "frames": ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]}
        self.checkmark_ = "\u2713"
        self.x_mark_ = "\u2717"
        self.specialChar_ = "!@#$%^&*()-_"

    def delete_db(self, filename, stored_master, entered_master):
        if not os.path.isfile(filename):
         raise PasswordFileDoesNotExist

        if stored_master != entered_master:
            raise MasterPasswordIncorrect

        with open(filename, "w") as f:
            json.dump({}, f)

        return True
    def delete_all_data(self, filename, master_file, stored_master, entered_master):
        if not os.path.isfile(filename):
            raise PasswordFileDoesNotExist

        if stored_master != entered_master:
            raise MasterPasswordIncorrect

    # delete password database
        with open(filename, "w") as f:
            json.dump({}, f)

    # delete master password file
        if os.path.isfile(master_file):
            with open(master_file, "w") as f:
                 json.dump({}, f)

    # delete recovery file if exists
        if os.path.exists("recovery.json"):
            os.remove("recovery.json")

        return True
    # ================= RECOVERY =================
    def __hash_text(self, text):
        return hashlib.sha256(text.encode()).hexdigest()

    def generate_recovery_code(self):
        code = secrets.token_hex(4)
        hashed = self.__hash_text(code)

        with open("recovery.json", "w") as f:
            json.dump({"recovery_code": hashed}, f)

        print(colored("⚠️ Save this recovery code:", "yellow"), code)
        return code

    def verify_recovery_code(self, user_input):
        if os.path.exists("recovery.json"):
            with open("recovery.json", "r") as f:
                data = json.load(f)
            return self.__hash_text(user_input) == data.get("recovery_code")
        return False

    # ================= PASSWORD INPUT =================
    def check_strength(self, password):
        if len(password) < 8:
            return "Weak"
        if not re.search("[A-Z]", password):
            return "Weak"
        if not re.search("[a-z]", password):
            return "Weak"
        if not re.search("[0-9]", password):
            return "Weak"
        if not re.search("[!@#$%^&*()\\-_]", password):
            return "Medium"
        return "Strong"

    def get_password_input(self):
        print("\nChoose Password Option:")
        print("1. Enter your own password")
        print("2. Generate strong password")

        choice = input("Enter choice (1/2): ")

        if choice == "1":
            user_pass = getpass.getpass("Enter your password: ")

            if user_pass.strip() == "":
                raise EmptyField

            print(colored(f"Password Strength: {self.check_strength(user_pass)}", "yellow"))
            return user_pass

        elif choice == "2":
            return self.generate_password()

        else:
            print(colored("Invalid choice ❌", "red"))
            return self.get_password_input()

    # ================= LIST PASSWORDS =================
    def list_passwords(self, filename):
        if not os.path.isfile(filename):
            raise PasswordFileDoesNotExist

        with open(filename, "r") as f:
            data = json.load(f)

        if not data:
            raise PasswordFileIsEmpty

        return list(data.keys())

    # ================= SAVE =================
    def __save_password(self, filename, data, nonce, website):
        spinner = Halo(text=colored("Saving", "green"), spinner=self.dots_, color="green")
        spinner.start()

        if os.path.isfile(filename):
            try:
                with open(filename, 'r') as f:
                    jfile = json.load(f)
            except:
                jfile = {}

        else:
            jfile = {}

        jfile[website] = {"nonce": nonce, "password": data}

        with open(filename, 'w') as f:
            json.dump(jfile, f, indent=4)

        spinner.stop()
        print(colored(f"{self.checkmark_} Saved successfully!", "green"))

    # ================= ENCRYPT =================
    def encrypt_data(self, filename, data, master_pass, website):
        key = (master_pass + "================")[:16].encode()
        cipher = AES.new(key, AES.MODE_EAX)

        nonce = cipher.nonce.hex()
        encrypted = cipher.encrypt(data.encode()).hex()

        self.__save_password(filename, encrypted, nonce, website)

    # ================= DECRYPT =================
    def decrypt_data(self, master_pass, website, filename):
        if not os.path.isfile(filename):
            raise PasswordFileDoesNotExist

        with open(filename, 'r') as f:
            jfile = json.load(f)

        if website not in jfile:
            raise PasswordNotFound

        nonce = bytes.fromhex(jfile[website]["nonce"])
        password = bytes.fromhex(jfile[website]["password"])

        key = (master_pass + "================")[:16].encode()
        cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)

        return cipher.decrypt(password).decode()

    # ================= GENERATE =================
    def generate_password(self):
        length = input("Enter Length (min 8): ")

        if length.lower() == "exit":
            raise UserExits

        if length.strip() == "":
            raise EmptyField

        if int(length) < 8:
            raise PasswordNotLongEnough

        spinner = Halo(text="Generating...", spinner=self.dots_)
        spinner.start()

        password = [
            random.choice(string.ascii_uppercase),
            random.choice(string.ascii_lowercase),
            random.choice(string.digits),
            random.choice(self.specialChar_)
        ]

        for _ in range(4, int(length)):
            password.append(random.choice(
                random.choice([
                    string.ascii_lowercase,
                    string.ascii_uppercase,
                    string.digits,
                    self.specialChar_
                ])
            ))

        random.shuffle(password)

        spinner.stop()
        return "".join(password)

    # ================= DELETE =================
    def delete_password(self, filename, website):
        if not os.path.isfile(filename):
            raise PasswordFileDoesNotExist

        with open(filename, "r") as f:
            data = json.load(f)

        if website not in data:
            raise PasswordNotFound

        del data[website]

        with open(filename, "w") as f:
            json.dump(data, f, indent=4)

        return True