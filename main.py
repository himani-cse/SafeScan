from report_generator import generate_pdf_report
import os
from androguard.misc import AnalyzeAPK
from analyzer import calculate_risk, get_safety_level
from colorama import Fore, init

init(autoreset=True)

def scan_apk(apk_path):
    print("\nAnalyzing APK...\n")

    try:
        a, d, dx = AnalyzeAPK(apk_path)
    except Exception as e:
        print(Fore.RED + "Error analyzing APK:", e)
        return

    permissions = a.get_permissions()

    if not permissions:
        print("No permissions found.")
        return

    print("Permissions Found:\n")
    for perm in permissions:
        print(" -", perm)

    score, detected_permissions, detected_combinations = calculate_risk(permissions)

    print("\n--- Risk Analysis ---\n")

    for perm, value in detected_permissions:
        print(f"{perm} → Risk Score: {value}")

    if detected_combinations:
        print("\nDangerous Combinations Detected:")
        for combo in detected_combinations:
            print(" + ".join(combo), "→ +40 Risk")

    print(f"\nTotal Risk Score: {score}")

    level = get_safety_level(score)

    if level == "CRITICAL RISK":
        print(Fore.RED + f"Safety Level: {level}")
    elif level == "HIGH RISK":
        print(Fore.RED + f"Safety Level: {level}")
    elif level == "MEDIUM RISK":
        print(Fore.YELLOW + f"Safety Level: {level}")
    else:
        print(Fore.GREEN + f"Safety Level: {level}")
    apk_name = os.path.basename(apk_path)

    generate_pdf_report(
        apk_name,
        permissions,
        score,
        detected_permissions,
        detected_combinations
    )

if __name__ == "__main__":
    apk_path = input("Enter path to APK file: ")
    scan_apk(apk_path)
