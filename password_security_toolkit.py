import re
import math
import secrets
import string
import os
import datetime
from getpass import getpass

from colorama import Fore, Style, init


init(autoreset=True)


# ==============================
# Banner
# ==============================

def show_banner():

    print(Fore.CYAN + """
╔══════════════════════════════════════╗
║      PASSWORD SECURITY TOOLKIT       ║
║            Version 2.0               ║
║        Cybersecurity Project         ║
╚══════════════════════════════════════╝
""")


# ==============================
# Load Common Password Database
# ==============================

def load_common_passwords():

    try:

        with open(
            "common_passwords.txt",
            "r"
        ) as file:

            return {
                line.strip().lower()
                for line in file
            }

    except FileNotFoundError:

        return set()



# ==============================
# Create Required Folders
# ==============================

def setup_environment():

    if not os.path.exists("reports"):

        os.makedirs("reports")



# ==============================
# History Logger
# ==============================

def save_history(message):

    try:

        with open(
            "history.log",
            "a"
        ) as file:

            timestamp = datetime.datetime.now()

            file.write(
                f"{timestamp} - {message}\n"
            )


    except Exception as error:

        print(
            Fore.RED +
            f"Logging Error: {error}"
        )



# ==============================
# Entropy Calculator
# ==============================

def calculate_entropy(password):

    charset = 0


    if re.search(r"[a-z]", password):
        charset += 26


    if re.search(r"[A-Z]", password):
        charset += 26


    if re.search(r"\d", password):
        charset += 10


    if re.search(
        r"[!@#$%^&*(),.?\":{}|<>\\/\[\]~+=_-]",
        password
    ):
        charset += 32


    if charset == 0:

        return 0


    entropy = len(password) * math.log2(charset)

    return round(entropy,2)



# ==============================
# Entropy Rating
# ==============================

def entropy_rating(entropy):

    if entropy < 40:

        return "Low"


    elif entropy < 70:

        return "Medium"


    else:

        return "High"
    # ==============================
# Sequential Pattern Detection
# ==============================

def check_sequential_patterns(password):

    patterns = [

        "123",
        "234",
        "345",
        "456",
        "567",
        "678",
        "789",

        "abc",
        "bcd",
        "cde",

        "qwerty",
        "asdf",
        "zxcv"

    ]


    password_lower = password.lower()


    for pattern in patterns:

        if pattern in password_lower:

            return True


    return False



# ==============================
# Repeated Character Detection
# ==============================

def check_repeated_characters(password):

    return bool(
        re.search(
            r"(.)\1\1",
            password
        )
    )



# ==============================
# Password Policy Checker
# ==============================

def password_policy(password, common_passwords):


    policy = {}


    policy["Minimum 8 Characters"] = (
        len(password) >= 8
    )


    policy["Uppercase Letter"] = bool(
        re.search(
            r"[A-Z]",
            password
        )
    )


    policy["Lowercase Letter"] = bool(
        re.search(
            r"[a-z]",
            password
        )
    )


    policy["Number"] = bool(
        re.search(
            r"\d",
            password
        )
    )


    policy["Special Character"] = bool(
        re.search(
            r"[!@#$%^&*(),.?\":{}|<>\\/\[\]~+=_-]",
            password
        )
    )


    policy["Not Common Password"] = (
        password.lower()
        not in common_passwords
    )


    policy["No Sequential Pattern"] = not check_sequential_patterns(
        password
    )


    policy["No Repeated Characters"] = not check_repeated_characters(
        password
    )


    return policy



# ==============================
# Password Analyzer
# ==============================

def analyze_password(password, common_passwords):


    policy = password_policy(
        password,
        common_passwords
    )


    passed = 0


    suggestions = []


    for rule, result in policy.items():


        if result:

            passed += 1


        else:

            suggestions.append(
                rule
            )


    percentage = round(
        (passed / len(policy)) * 100
    )



    if percentage < 50:

        strength = "Weak"


    elif percentage < 80:

        strength = "Medium"


    else:

        strength = "Strong"



    entropy = calculate_entropy(
        password
    )


    return {

        "Strength": strength,

        "Score": f"{passed}/{len(policy)}",

        "Percentage": f"{percentage}%",

        "Entropy": f"{entropy} bits",

        "Entropy Rating": entropy_rating(
            entropy
        ),

        "Policy": policy,

        "Suggestions": suggestions

    }



# ==============================
# Display Analysis Result
# ==============================

def display_analysis(result):


    print(
        Fore.CYAN +
        "\n========== ANALYSIS RESULT =========="
    )


    strength = result["Strength"]


    if strength == "Strong":

        color = Fore.GREEN


    elif strength == "Medium":

        color = Fore.YELLOW


    else:

        color = Fore.RED



    print(
        f"Strength          : {color}{strength}"
    )


    print(
        f"Security Score    : {result['Score']}"
    )


    print(
        f"Strength Percentage: {result['Percentage']}"
    )


    print(
        f"Entropy           : {result['Entropy']}"
    )


    print(
        f"Entropy Rating    : {result['Entropy Rating']}"
    )



    print(
        Fore.CYAN +
        "\n---------- PASSWORD POLICY ----------"
    )


    for rule, status in result["Policy"].items():


        if status:

            print(
                Fore.GREEN +
                f"✔ {rule}"
            )

        else:

            print(
                Fore.RED +
                f"✖ {rule}"
            )



    if result["Suggestions"]:


        print(
            Fore.YELLOW +
            "\nSuggestions:"
        )


        for item in result["Suggestions"]:

            print(
                "- " + item
            )


    else:


        print(
            Fore.GREEN +
            "\nExcellent password!"
        )
        # ==============================
# Secure Password Generator
# ==============================

def generate_password():

    try:

        length = int(
            input(
                "\nPassword Length (minimum 8): "
            )
        )


        if length < 8:

            raise ValueError(
                "Password length must be at least 8."
            )


        use_upper = input(
            "Include Uppercase? (y/n): "
        ).lower() == "y"


        use_lower = input(
            "Include Lowercase? (y/n): "
        ).lower() == "y"


        use_numbers = input(
            "Include Numbers? (y/n): "
        ).lower() == "y"


        use_symbols = input(
            "Include Symbols? (y/n): "
        ).lower() == "y"



        characters = ""


        password = []



        if use_upper:

            characters += string.ascii_uppercase

            password.append(
                secrets.choice(
                    string.ascii_uppercase
                )
            )



        if use_lower:

            characters += string.ascii_lowercase

            password.append(
                secrets.choice(
                    string.ascii_lowercase
                )
            )



        if use_numbers:

            characters += string.digits

            password.append(
                secrets.choice(
                    string.digits
                )
            )



        if use_symbols:

            characters += string.punctuation

            password.append(
                secrets.choice(
                    string.punctuation
                )
            )



        if not characters:

            raise ValueError(
                "Select at least one character option."
            )



        while len(password) < length:

            password.append(
                secrets.choice(
                    characters
                )
            )



        secrets.SystemRandom().shuffle(
            password
        )


        return "".join(password)



    except ValueError as error:

        print(
            Fore.RED +
            str(error)
        )

        return None



# ==============================
# Report Generator
# ==============================

def save_report(result):


    filename = (
        "reports/password_report_"
        +
        datetime.datetime.now()
        .strftime("%Y%m%d_%H%M%S")
        +
        ".txt"
    )


    with open(
        filename,
        "w"
    ) as file:


        file.write(
            "PASSWORD SECURITY REPORT\n"
        )

        file.write(
            "="*35 +
            "\n\n"
        )


        file.write(
            f"Strength: {result['Strength']}\n"
        )


        file.write(
            f"Score: {result['Score']}\n"
        )


        file.write(
            f"Percentage: {result['Percentage']}\n"
        )


        file.write(
            f"Entropy: {result['Entropy']}\n"
        )


        file.write(
            f"Entropy Rating: {result['Entropy Rating']}\n\n"
        )


        file.write(
            "Password Policy:\n"
        )


        for rule,status in result["Policy"].items():


            file.write(
                f"{rule}: {status}\n"
            )



        file.write(
            "\nSuggestions:\n"
        )


        for item in result["Suggestions"]:

            file.write(
                f"- {item}\n"
            )



    return filename



# ==============================
# Main Program
# ==============================

def main():


    setup_environment()


    common_passwords = load_common_passwords()



    while True:


        show_banner()


        print(
            Fore.YELLOW +
            """
1. Analyze Password
2. Generate Secure Password
3. Exit
"""
        )


        choice = input(
            Fore.GREEN +
            "Choose option: "
        )



        try:


            # ----------------------
            # Analyze Password
            # ----------------------

            if choice == "1":


                password = getpass(
                    "\nEnter Password: "
                )


                if not password:


                    print(
                        Fore.RED +
                        "Password cannot be empty."
                    )

                    continue



                result = analyze_password(
                    password,
                    common_passwords
                )


                display_analysis(
                    result
                )


                save_history(
                    "Password analyzed"
                )



                save = input(
                    "\nSave Report? (y/n): "
                ).lower()



                if save == "y":


                    report = save_report(
                        result
                    )


                    print(
                        Fore.GREEN +
                        f"Report saved: {report}"
                    )



            # ----------------------
            # Generate Password
            # ----------------------

            elif choice == "2":


                password = generate_password()



                if password:


                    print(
                        Fore.GREEN +
                        "\nGenerated Secure Password:"
                    )


                    print(
                        Fore.CYAN +
                        password
                    )


                    save_history(
                        "Secure password generated"
                    )



            # ----------------------
            # Exit
            # ----------------------

            elif choice == "3":


                print(
                    Fore.CYAN +
                    "\nThank you for using Password Security Toolkit!"
                )


                break



            else:


                print(
                    Fore.RED +
                    "Invalid option."
                )



        except Exception as error:


            print(
                Fore.RED +
                f"Unexpected Error: {error}"
            )



# ==============================
# Program Start
# ==============================

if __name__ == "__main__":

    main()