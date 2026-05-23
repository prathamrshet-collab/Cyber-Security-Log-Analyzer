from collections import Counter
from datetime import datetime


def analyze_security_logs(filename):

    info_count = 0
    warning_count = 0
    error_count = 0
    alert_count = 0
    threat_count = 0

    errors = []
    threats = []
    alerts = []
    warnings = []

    try:

        # Read log file
        with open(filename, "r") as file:
            logs = file.readlines()

        # Process logs
        for line in logs:

            line = line.strip()

            if "INFO" in line:
                info_count += 1

            elif "WARNING" in line:
                warning_count += 1
                warnings.append(line)

            elif "ERROR" in line:
                error_count += 1
                errors.append(line)

            elif "ALERT" in line:
                alert_count += 1
                alerts.append(line)

            elif "THREAT" in line:
                threat_count += 1
                threats.append(line)

        # Calculate Risk
        total_risk = error_count + alert_count + threat_count

        if total_risk >= 15:
            risk_level = "CRITICAL RISK"

        elif total_risk >= 8:
            risk_level = "HIGH RISK"

        else:
            risk_level = "MODERATE RISK"

        # Common Threat Terms
        words = []

        for threat in threats:
            words.extend(threat.split())

        common_words = Counter(words).most_common(10)

        # Generate report.txt
        with open("report.txt", "w") as report:

            report.write("====================================================\n")
            report.write("        CYBER SECURITY ANALYSIS REPORT\n")
            report.write("====================================================\n\n")

            report.write(f"Report Generated : {datetime.now()}\n\n")

            report.write("---------------- SYSTEM SUMMARY -------------------\n")

            report.write(f"INFO Logs      : {info_count}\n")
            report.write(f"WARNING Logs   : {warning_count}\n")
            report.write(f"ERROR Logs     : {error_count}\n")
            report.write(f"ALERT Logs     : {alert_count}\n")
            report.write(f"THREAT Logs    : {threat_count}\n\n")

            report.write("---------------- SYSTEM STATUS --------------------\n")

            report.write(f"Overall Threat Level : {risk_level}\n\n")

            report.write("---------------- WARNING LOGS ---------------------\n")

            for warning in warnings:
                report.write(warning + "\n")

            report.write("\n---------------- ERROR LOGS -----------------------\n")

            for error in errors:
                report.write(error + "\n")

            report.write("\n---------------- ALERT LOGS -----------------------\n")

            for alert in alerts:
                report.write(alert + "\n")

            report.write("\n---------------- THREAT LOGS ----------------------\n")

            for threat in threats:
                report.write(threat + "\n")

            report.write("\n------------ COMMON SECURITY TERMS ----------------\n")

            for word, count in common_words:
                report.write(f"{word} : {count} times\n")

            report.write("\n====================================================\n")
            report.write("      ANALYSIS COMPLETED SUCCESSFULLY\n")
            report.write("====================================================\n")

        print("\nreport.txt generated successfully!")
        print("Open report.txt to view the full security report.\n")

    except FileNotFoundError:
        print("log.txt file not found!")

    except Exception as e:
        print("Unexpected Error:", e)


# Main Function
analyze_security_logs("log.txt")