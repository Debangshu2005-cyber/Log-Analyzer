from collections import Counter
import csv
import re

log_file = "logs.txt"

info_count = 0
warning_count = 0
error_count = 0

failed_logins = []
ip_addresses = []

with open(log_file, "r") as file:
    for line in file:

        if "INFO" in line:
            info_count += 1

        elif "WARNING" in line:
            warning_count += 1

        elif "ERROR" in line:
            error_count += 1

        if "Failed login attempt" in line:
            failed_logins.append(line)

        # Extract IP
        ip = re.findall(r"\d+\.\d+\.\d+\.\d+", line)
        if ip:
            ip_addresses.append(ip[0])

ip_counter = Counter(ip_addresses)

print("\n------ Log Analysis Report ------")
print("INFO:", info_count)
print("WARNING:", warning_count)
print("ERROR:", error_count)

print("\nFailed Login Attempts:", len(failed_logins))

print("\nTop IP Addresses:")
for ip, count in ip_counter.most_common():
    print(ip, ":", count)

print("\n⚠ Possible Brute Force IPs:")

for ip, count in ip_counter.items():
    if count >= 3:
        print(ip, "-> Suspicious Activity")

# Save report
with open("report.txt", "w") as report:

    report.write("Log Analysis Report\n")
    report.write("-------------------\n")
    report.write(f"INFO: {info_count}\n")
    report.write(f"WARNING: {warning_count}\n")
    report.write(f"ERROR: {error_count}\n\n")

    report.write(f"Failed Logins: {len(failed_logins)}\n\n")

    report.write("IP Activity:\n")
    for ip, count in ip_counter.items():
        report.write(f"{ip} : {count}\n")

# CSV Report
with open("report.csv", "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(["IP Address", "Attempts"])

    for ip, count in ip_counter.items():
        writer.writerow([ip, count])

print("\nReport saved to report.txt and report.csv")
