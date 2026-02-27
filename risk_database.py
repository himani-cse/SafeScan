# Risk scores for sensitive permissions
RISKY_PERMISSIONS = {
    "android.permission.READ_SMS": 30,
    "android.permission.RECEIVE_SMS": 25,
    "android.permission.SEND_SMS": 30,
    "android.permission.READ_CONTACTS": 20,
    "android.permission.WRITE_CONTACTS": 20,
    "android.permission.ACCESS_FINE_LOCATION": 15,
    "android.permission.ACCESS_COARSE_LOCATION": 10,
    "android.permission.RECORD_AUDIO": 20,
    "android.permission.CAMERA": 15,
    "android.permission.READ_CALL_LOG": 25,
    "android.permission.WRITE_CALL_LOG": 25,
    "android.permission.READ_EXTERNAL_STORAGE": 10,
    "android.permission.WRITE_EXTERNAL_STORAGE": 15,
    "android.permission.INTERNET": 10
}


# Dangerous permission combinations (high malware indicator)
DANGEROUS_COMBINATIONS = [
    # OTP Hijacking pattern
    ("android.permission.READ_SMS", "android.permission.INTERNET"),

    # Data Exfiltration pattern
    ("android.permission.READ_CONTACTS", "android.permission.INTERNET"),

    # Spyware pattern
    ("android.permission.RECORD_AUDIO", "android.permission.INTERNET"),

    # Call spying pattern
    ("android.permission.READ_CALL_LOG", "android.permission.INTERNET"),

    # Full surveillance pattern
    ("android.permission.CAMERA", "android.permission.RECORD_AUDIO")
]

