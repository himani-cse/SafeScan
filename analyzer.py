from risk_database import RISKY_PERMISSIONS, DANGEROUS_COMBINATIONS


def calculate_risk(permissions):
    total_score = 0
    detected_permissions = []
    detected_combinations = []

    # Check individual risky permissions
    for perm in permissions:
        if perm in RISKY_PERMISSIONS:
            score = RISKY_PERMISSIONS[perm]
            total_score += score
            detected_permissions.append((perm, score))

    # Check dangerous combinations
    for combo in DANGEROUS_COMBINATIONS:
        if all(permission in permissions for permission in combo):
            total_score += 40  # Combination penalty
            detected_combinations.append(combo)

    return total_score, detected_permissions, detected_combinations


def get_safety_level(score):
    if score >= 100:
        return "CRITICAL RISK"
    elif score >= 60:
        return "HIGH RISK"
    elif score >= 30:
        return "MEDIUM RISK"
    else:
        return "LOW RISK"
    