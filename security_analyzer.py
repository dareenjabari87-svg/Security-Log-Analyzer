
def read_file():
    """Reads records from events.txt. Returns an empty list if the file does not exist."""
    try:
        records = []

        with open("events.txt", "r") as file:
            for line in file:
                records.append(line.strip())

        return records

    except FileNotFoundError:
        print("File not found!")
        return []


def extract_data(record):
    """Extracts username, IP address, and status from a record."""
    username = ""
    ip = ""
    status = ""
    commas = 0

    for char in record:
        if char == ",":
            commas += 1
        elif commas == 0:
            username += char
        elif commas == 1:
            ip += char
        else:
            status += char

    return username, ip, status


def validate_record(record):
    """Checks the record format and makes sure the status is valid."""
    username, ip, status = extract_data(record)
    commas = 0

    for char in record:
        if char == ",":
            commas += 1

    if commas != 2:
        return False

    if username.strip() == "" or ip.strip() == "" or status.strip() == "":
        return False

    if status.strip() != "SUCCESS" and status.strip() != "FAILED":
        return False

    return True


def analyze_records(records):
    """Counts successful and failed login attempts for each user.Counts failed attempts by IP address.Separates valid and invalid records."""
    success_users = {}
    failed_users = {}
    failed_ips = {}

    valid = []
    invalid = []

    for record in records:
        if validate_record(record):
            username, ip, status = extract_data(record)

            username = username.strip()
            ip = ip.strip()
            status = status.strip()

            valid.append(record)

            if status == "SUCCESS":
                if username in success_users:
                    success_users[username] += 1
                else:
                    success_users[username] = 1

            else:
                if username in failed_users:
                    failed_users[username] += 1
                else:
                    failed_users[username] = 1

                if ip in failed_ips:
                    failed_ips[ip] += 1
                else:
                    failed_ips[ip] = 1

        else:
            invalid.append(record)

    return success_users, failed_users, failed_ips, valid, invalid

def find_suspicious(data):
    """Finds users and IP addresses with three or more failed attempts."""
    suspicious_users = []
    suspicious_ips = []

    failed_users = data[1]
    failed_ips = data[2]

    for username in failed_users:
        if failed_users[username] >= 3:
            suspicious_users.append(username)

    for ip in failed_ips:
        if failed_ips[ip] >= 3:
            suspicious_ips.append(ip)

    return suspicious_users, suspicious_ips


def find_highest_failed(failed_users):
    """Finds the user or users with the highest failed attempts."""
    highest = 0
    highest_users = []

    for username in failed_users:
        if failed_users[username] > highest:
            highest = failed_users[username]

    for username in failed_users:
        if failed_users[username] == highest:
            highest_users.append(username)

    return highest, highest_users


def write_invalid(invalid):
    """Saves invalid records in invalid_events.txt."""
    with open("invalid_events.txt", "w") as file:
        for record in invalid:
            file.write(record + "\n")


def generate_report(records, data):
    """Generates the security report and saves it in a file."""
    success_users = data[0]
    failed_users = data[1]
    failed_ips = data[2]
    valid = data[3]
    invalid = data[4]

    success_count = 0
    failed_count = 0

    for username in success_users:
        success_count += success_users[username]

    for username in failed_users:
        failed_count += failed_users[username]

    total = len(records)
    valid_count = len(valid)
    invalid_count = len(invalid)

    if valid_count > 0:
        percentage = failed_count / valid_count * 100
    else:
        percentage = 0

    suspicious_users, suspicious_ips = find_suspicious(data)
    highest, highest_users = find_highest_failed(failed_users)

    with open("security_report.txt", "w") as file:

        file.write("========== SECURITY LOG REPORT ==========\n")
        file.write("Total Records: " + str(total) + "\n")
        file.write("Valid Records: " + str(valid_count) + "\n")
        file.write("Invalid Records: " + str(invalid_count) + "\n")
        file.write("Successful Logins: " + str(success_count) + "\n")
        file.write("Failed Logins: " + str(failed_count) + "\n")
        file.write("Failure Percentage: " + str(round(percentage, 2)) + "%\n")

        file.write("\nFAILED ATTEMPTS BY USER\n")

        for username in failed_users:
            file.write(username + ": " + str(failed_users[username]) + "\n")

        file.write("\nFAILED ATTEMPTS BY IP ADDRESS\n")

        for ip in failed_ips:
            file.write(ip + ": " + str(failed_ips[ip]) + "\n")

        file.write("\nSUSPICIOUS ACTIVITY\n")

        for username in suspicious_users:
            file.write("Suspicious User: " + username + "\n")

        for ip in suspicious_ips:
            file.write("Suspicious IP: " + ip + "\n")

        if len(highest_users) > 0:
            for username in highest_users:
                file.write("Highest Failed Attempts: " + username + " (" + str(highest) + ")\n")
        else:
            file.write("No failed attempts found.\n")

        if len(suspicious_users) > 0 or len(suspicious_ips) > 0:
            file.write("Security Alert: Suspicious activity detected!\n")
        else:
            file.write("No suspicious activity detected.\n")

        file.write("=========================================\n")

    print("Report created successfully!")


def main():
    """Runs the security log analyzer program."""
    records = read_file()

    if len(records) == 0:
        print("The file is empty or no records were found.")
        return

    data = analyze_records(records)

    write_invalid(data[4])
    generate_report(records, data)


main()
