from fpdf import FPDF
from analyzer import get_safety_level


def generate_pdf_report(apk_name, permissions, score, detected_permissions, detected_combinations):

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=10)
    pdf.add_page()

    pdf.set_font("Arial", "B", 16)
    pdf.cell(0, 10, "SafeScan Mobile Security Report", ln=True)

    pdf.set_font("Arial", "", 12)
    pdf.cell(0, 10, f"APK Name: {apk_name}", ln=True)
    pdf.cell(0, 10, f"Total Risk Score: {score}", ln=True)
    pdf.cell(0, 10, f"Safety Level: {get_safety_level(score)}", ln=True)

    pdf.ln(10)

    pdf.set_font("Arial", "B", 14)
    pdf.cell(0, 10, "Permissions Found:", ln=True)

    pdf.set_font("Arial", "", 11)
    for perm in permissions:
        pdf.multi_cell(0, 8, perm)

    pdf.ln(5)

    pdf.set_font("Arial", "B", 14)
    pdf.cell(0, 10, "Risky Permissions Detected:", ln=True)

    pdf.set_font("Arial", "", 11)
    for perm, value in detected_permissions:
        pdf.multi_cell(0, 8, f"{perm} -> Risk Score: {value}")

    if detected_combinations:
        pdf.ln(5)
        pdf.set_font("Arial", "B", 14)
        pdf.cell(0, 10, "Dangerous Combinations:", ln=True)

        pdf.set_font("Arial", "", 11)
        for combo in detected_combinations:
            pdf.multi_cell(0, 8, " + ".join(combo) + " → +40 Risk")

    pdf.output("SafeScan_Report.pdf")

    print("\nPDF Report Generated: SafeScan_Report.pdf")
    