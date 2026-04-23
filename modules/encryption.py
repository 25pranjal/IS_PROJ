import json
import re
import string
import os
import random
import secrets
import hashlib
import getpass
import base64

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
from halo import Halo
from termcolor import colored

from modules.exceptions import *


class DataManip:
    def __init__(self):
        self.dots_ = {"interval": 80, "frames": ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]}
        self.checkmark_ = "\u2713"
        self.x_mark_ = "\u2717"
        self.specialChar_ = "!@#$%^&*()-_"
        
        # PBKDF2 configuration
        self.pbkdf2_iterations = 100000
        self.key_length = 32

    def _derive_aes_key(self, master_password, salt):
        """Derive a 256-bit AES key from master password using PBKDF2"""
        key = PBKDF2(
            master_password,
            salt,
            dkLen=self.key_length,
            count=self.pbkdf2_iterations,
            hmac_hash_module=SHA256
        )
        return key

    def delete_db(self, filename, stored_master_data, entered_master):
        """Delete only passwords database"""
        if not os.path.isfile(filename):
            raise PasswordFileDoesNotExist

        # Verify master password
        if not self.verify_master_password(entered_master, stored_master_data):
            raise MasterPasswordIncorrect

        # Clear the password database
        with open(filename, "w") as f:
            json.dump({}, f)

        return True
    
    def delete_all_data(self, filename, master_file, stored_master_data, entered_master):
        """Delete ALL data including master password"""
        if not os.path.isfile(filename):
            raise PasswordFileDoesNotExist

        # Verify master password
        if not self.verify_master_password(entered_master, stored_master_data):
            raise MasterPasswordIncorrect

        # Clear the password database
        with open(filename, "w") as f:
            json.dump({}, f)
        
        # Clear the master password file (write empty dict)
        if os.path.isfile(master_file):
            with open(master_file, "w") as f:
                json.dump({}, f)

        # Delete recovery file if exists
        if os.path.exists("recovery.json"):
            try:
                os.remove("recovery.json")
            except:
                pass

        return True
    
    # ================= MASTER PASSWORD HASHING =================
    def hash_master_password(self, password):
        """Hash master password using PBKDF2"""
        salt = get_random_bytes(32)
        hash_result = PBKDF2(
            password,
            salt,
            dkLen=64,
            count=self.pbkdf2_iterations,
            hmac_hash_module=SHA256
        )
        
        return {
            'salt': base64.b64encode(salt).decode('utf-8'),
            'hash': base64.b64encode(hash_result).decode('utf-8')
        }
    
    def verify_master_password(self, entered_password, stored_data):
        """Verify master password against stored PBKDF2 hash"""
        # Handle different storage formats
        if isinstance(stored_data, dict):
            # Check for new PBKDF2 format
            if 'salt' in stored_data and 'hash' in stored_data:
                try:
                    salt = base64.b64decode(stored_data['salt'])
                    stored_hash = base64.b64decode(stored_data['hash'])
                    
                    computed_hash = PBKDF2(
                        entered_password,
                        salt,
                        dkLen=64,
                        count=self.pbkdf2_iterations,
                        hmac_hash_module=SHA256
                    )
                    return computed_hash == stored_hash
                except:
                    return False
            
            # Check for legacy SHA256 format
            elif 'Master' in stored_data:
                return hashlib.sha256(entered_password.encode('utf-8')).hexdigest() == stored_data['Master']
        
        # If stored_data is a string (legacy hash)
        elif isinstance(stored_data, str):
            return hashlib.sha256(entered_password.encode('utf-8')).hexdigest() == stored_data
        
        return False

    # ================= RECOVERY =================
    def __hash_text(self, text, salt=None):
        """Hash text using PBKDF2 for recovery codes"""
        if salt is None:
            salt = get_random_bytes(16)
        hash_result = PBKDF2(text, salt, dkLen=32, count=100000, hmac_hash_module=SHA256)
        return hash_result, salt

    def generate_recovery_code(self):
        code = secrets.token_hex(8)
        hash_result, salt = self.__hash_text(code)
        
        recovery_data = {
            'hash': base64.b64encode(hash_result).decode('utf-8'),
            'salt': base64.b64encode(salt).decode('utf-8')
        }
        
        with open("recovery.json", "w") as f:
            json.dump(recovery_data, f)

        print(colored("⚠️ Save this recovery code:", "yellow"), code)
        print(colored("⚠️ This is the ONLY way to recover your vault if you forget the password!", "red"))
        return code

    def verify_recovery_code(self, user_input):
        if os.path.exists("recovery.json"):
            try:
                with open("recovery.json", "r") as f:
                    data = json.load(f)
                
                if 'hash' in data and 'salt' in data:
                    stored_hash = base64.b64decode(data['hash'])
                    salt = base64.b64decode(data['salt'])
                    computed_hash, _ = self.__hash_text(user_input, salt)
                    return computed_hash == stored_hash
            except:
                return False
        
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
    def __save_password(self, filename, data, nonce, website, salt, tag=None):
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

        jfile[website] = {
            "nonce": nonce,
            "password": data,
            "salt": salt
        }
        
        if tag:
            jfile[website]["tag"] = tag

        with open(filename, 'w') as f:
            json.dump(jfile, f, indent=4)

        spinner.stop()
        print(colored(f"{self.checkmark_} Saved successfully!", "green"))

    # ================= ENCRYPT =================
    def encrypt_data(self, filename, data, master_pass, website):
        """Encrypt data using AES-256 with key derived via PBKDF2"""
        salt = get_random_bytes(32)
        key = self._derive_aes_key(master_pass, salt)
        nonce = get_random_bytes(16)
        cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
        ciphertext = cipher.encrypt(data.encode('utf-8'))
        tag = cipher.digest()
        
        self.__save_password(filename, ciphertext.hex(), nonce.hex(), website, salt.hex(), tag.hex())

    # ================= DECRYPT =================
    def decrypt_data(self, master_pass, website, filename):
        """Decrypt data using AES-256 with key derived via PBKDF2"""
        if not os.path.isfile(filename):
            raise PasswordFileDoesNotExist

        with open(filename, 'r') as f:
            jfile = json.load(f)

        if website not in jfile:
            raise PasswordNotFound

        entry = jfile[website]
        nonce = bytes.fromhex(entry["nonce"])
        ciphertext = bytes.fromhex(entry["password"])
        salt = bytes.fromhex(entry["salt"])
        tag = bytes.fromhex(entry["tag"]) if "tag" in entry else None
        
        key = self._derive_aes_key(master_pass, salt)
        cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
        
        try:
            if tag:
                plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            else:
                plaintext = cipher.decrypt(ciphertext)
            return plaintext.decode('utf-8')
        except ValueError:
            raise MasterPasswordIncorrect()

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