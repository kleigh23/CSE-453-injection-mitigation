"""
SQL Injection Mitigation Lab

Authors: Nicholas Wilkins, Kelley Robertson, Kyle Davies, and Cecelia Pendell
Class: CSE 453 - Computer Security
Date: February 14th, 2026

Description:
This program generates query strings and tests them using both valid and 
malicious inputs to demonstrate injection attacks. It includes test cases 
for multiple attack types, functions to execute the tests, and two mitigation 
methods: a weak mitigation function and a strong mitigation function to compare 
their effectiveness.
"""
# ============================================================
# Query Generation Function
# ============================================================
'''
This function generates a SQL query string based on the provided username and password.
'''
def generate_query(username: str, password: str) -> str:
    return f"SELECT * FROM users WHERE username='{username}' AND password='{password}';"

# ============================================================
# Weak Mitigation Functions
# ============================================================
def weak_sanitize(input_string: str) -> str:
    '''
    This function performs a weak sanitization by escaping single quotes in the input string.
    '''
    return input_string.replace("'", "''")

def generate_query_weak_sanitization(username: str, password: str) -> str:
    '''
    This function generates a SQL query string using weak sanitization on the username and password.
    '''
    sanitized_username = weak_sanitize(username)
    sanitized_password = weak_sanitize(password)
    return f"SELECT * FROM users WHERE username='{sanitized_username}' AND password='{sanitized_password}';"

def weak_mitigation_test_case_execution() -> None:
    print("\n====== WEAK MITIGATION TESTS =======\n")
    tests: list[tuple[str, str]] = tautology_tests + union_tests + additional_statement_tests + comment_tests
    for username, password in tests:
        print(f"Input: ({username}, {password})")
        print("Sanitized Query:", generate_query_weak_sanitization(username, password))
        print()

# ============================================================
# Strong Mitigation Functions
# ============================================================
def strong_sanitize(input_string: str) -> str:
    '''
    This function performs a strong sanitization by allowing only alphanumeric characters and underscores in the input string.
    '''
    allowed_characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_" 
    return "".join(char for char in input_string if char in allowed_characters)

def generate_query_strong_sanitization(username: str, password: str) -> str:
    '''
    This function generates a SQL query string using strong sanitization on the username and password.
    '''
    sanitized_username = strong_sanitize(username)
    sanitized_password = strong_sanitize(password)
    return f"SELECT * FROM users WHERE username='{sanitized_username}' AND password='{sanitized_password}';"

def strong_mitigation_test_case_execution() -> None:
    print("\n====== STRONG MITIGATION TESTS =======\n")
    tests: list[tuple[str, str]] = tautology_tests + union_tests + additional_statement_tests + comment_tests
    for username, password in tests:
        print(f"Input: ({username}, {password})")
        print("Sanitized Query:", generate_query_strong_sanitization(username, password))
        print()
    

# ============================================================
# Test Cases and Test Runners
# ============================================================

# Valid test cases and function
valid_test_cases: list[tuple[str, str]] = [
    ("alice_1", "pass123"),
    ("bob99", "secure_pass"),
    ("charlie", "abc123"),
    ("user_2026", "mypassword")
]

def test_valid_inputs() -> None:
    print("\n====== VALID INPUT TESTS =======\n")
    for u, p in valid_test_cases:
        print(generate_query(u, p), "\n")


# Tautology test cases and function
tautology_tests: list[tuple[str, str]] = [
    ("' OR '1'='1", "anything"),
    ("admin' OR '1'='1", "x"),
    ("' OR 1=1 --", "x"),
    ("user' OR 'a'='a", "x")
]

def test_tautology() -> None:
    print("\n====== TAUTOLOGY ATTACK TESTS =======\n")
    for u, p in tautology_tests:
        print(generate_query(u, p), "\n")


# Union test cases and function
union_tests: list[tuple[str, str]] = [
    ("' UNION SELECT username, password FROM users --", "x"),
    ("1' UNION SELECT * FROM users --", "x"),
    ("' UNION SELECT NULL, NULL --", "x"),
    ("' UNION SELECT creditcard, ssn FROM secrets --", "x")
]

def test_union() -> None:
    print("\n====== UNION ATTACK TESTS =======\n")
    for u, p in union_tests:
        print(generate_query(u, p), "\n")


# Additional Statement test cases and function
additional_statement_tests: list[tuple[str, str]] = [
    ("'; DROP TABLE users; --", "x"),
    ("'; UPDATE users SET role='admin'; --", "x"),
    ("'; DELETE FROM users; --", "x"),
    ("'; INSERT INTO users VALUES('hacker','pass'); --", "x")
]

def test_additional_statements() -> None:
    print("\n====== ADDITIONAL STATEMENT ATTACK TESTS =======\n")
    for u, p in additional_statement_tests:
        print(generate_query(u, p), "\n")


# Comment test cases and function
comment_tests: list[tuple[str, str]] = [
    ("admin' --", "x"),
    ("' OR '1'='1' --", "x"),
    ("user' #", "x"),
    ("' OR 'a'='a' /*", "x")
]

def test_comment_attacks() -> None:
    print("\n====== COMMENT ATTACK TESTS =======\n")
    for u, p in comment_tests:
        print(generate_query(u, p), "\n")

# ============================================================
# Main Function
# ============================================================
def main():
    print("\nWelcome to the SQL Injection Mitigation Lab!\n")
    running = True
    while running:
        print("Select an option:")
        print("1. Run valid input tests") 
        print("2. Run tautology attack tests") 
        print("3. Run UNION attack tests") 
        print("4. Run additional statement attack tests") 
        print("5. Run comment attack tests")
        print("6. Run weak mitigation tests") 
        print("7. Run strong mitigation tests") 
        print("0. Exit")

        choice = input("Enter your choice (1/2/3/4/5/6/7/0): ")
        choice = choice.strip()

        if choice == "1":
            test_valid_inputs()
        elif choice == "2":
            test_tautology()
        elif choice == "3":
            test_union()
        elif choice == "4":
            test_additional_statements()
        elif choice == "5":
            test_comment_attacks()
        elif choice == "6":
            weak_mitigation_test_case_execution()
        elif choice == "7":
            strong_mitigation_test_case_execution()
        elif choice == "0":
            print("\nExiting the program. Goodbye!\n")
            running = False
        else:
            print("Invalid choice. Please enter a number between 0 and 7.\n")

if __name__ == "__main__":
    main()